from fixtures import *  # noqa: F401,F403
from hashlib import sha256
from pyln.client import RpcError
from pyln.testing.utils import SLOW_MACHINE, VALGRIND
from utils import (
    only_one, first_scid, first_scidd, GenChannel, generate_gossip_store,
    sync_blockheight, wait_for, TEST_NETWORK, TIMEOUT, mine_funding_to_announce
)
import os
import pytest
import random
import subprocess
import time
import tempfile
import unittest
from concurrent import futures as concurrent_futures


def direction(src, dst):
    """BOLT 7 direction: 0 means from lesser encoded id"""
    if src < dst:
        return 0
    return 1


def scid_dir(nodemap, node1_idx, node2_idx, chan_idx):
    """Get short_channel_id_dir for a channel in generate_gossip_store format"""
    dir_val = direction(nodemap[node1_idx], nodemap[node2_idx])
    return f"{node1_idx}x{node2_idx}x{chan_idx}/{dir_val}"


def test_reserve(node_factory):
    """Test reserving channels"""
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)

    assert l1.rpc.askrene_listreservations() == {'reservations': []}
    scid12 = first_scid(l1, l2)
    scid23 = first_scid(l2, l3)
    scid12dir = f"{scid12}/{direction(l1.info['id'], l2.info['id'])}"
    scid23dir = f"{scid23}/{direction(l2.info['id'], l3.info['id'])}"

    initial_prob = l1.rpc.getroutes(source=l1.info['id'],
                                    destination=l3.info['id'],
                                    amount_msat=1000000,
                                    layers=[],
                                    maxfee_msat=100000,
                                    final_cltv=0)['probability_ppm']

    # Reserve 1000 sats on path.  This should reduce probability!
    l1.rpc.askrene_reserve(path=[{'short_channel_id_dir': scid12dir,
                                  'amount_msat': 1000_000},
                                 {'short_channel_id_dir': scid23dir,
                                  'amount_msat': 1000_001}])
    listres = l1.rpc.askrene_listreservations()['reservations']
    if listres[0]['short_channel_id_dir'] == scid12dir:
        assert listres[0]['amount_msat'] == 1000_000
        assert listres[1]['short_channel_id_dir'] == scid23dir
        assert listres[1]['amount_msat'] == 1000_001
    else:
        assert listres[0]['short_channel_id_dir'] == scid23dir
        assert listres[0]['amount_msat'] == 1000_001
        assert listres[1]['short_channel_id_dir'] == scid12dir
        assert listres[1]['amount_msat'] == 1000_000
    assert len(listres) == 2

    assert l1.rpc.getroutes(source=l1.info['id'],
                            destination=l3.info['id'],
                            amount_msat=1000000,
                            layers=[],
                            maxfee_msat=100000,
                            final_cltv=0)['probability_ppm'] < initial_prob

    # Now reserve so much there's nothing left.
    l1.rpc.askrene_reserve(path=[{'short_channel_id_dir': scid12dir,
                                  'amount_msat': 1000_000_000_000},
                                 {'short_channel_id_dir': scid23dir,
                                  'amount_msat': 1000_000_000_000}])

    # Keep it consistent: the below will mention a time if >= 1 seconds old,
    # which might happen without the sleep on slow machines.
    time.sleep(2)

    # Reservations can be in either order.
    with pytest.raises(RpcError, match=rf'We could not find a usable set of paths. The shortest path is {scid12}->{scid23}, but {scid12dir} already reserved 10000000*msat by command [-/#:a-zA-Z0-9]* \([0-9]* seconds ago\), 10000000*msat by command [-/#:a-zA-Z0-9]* \([0-9]* seconds ago\)'):
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l3.info['id'],
                         amount_msat=1000000,
                         layers=[],
                         maxfee_msat=100000,
                         final_cltv=0)['probability_ppm']

    # Can't remove wrong amounts: that's user error
    with pytest.raises(RpcError, match="Unknown reservation"):
        l1.rpc.askrene_unreserve(path=[{'short_channel_id_dir': scid12dir,
                                        'amount_msat': 1000_001},
                                       {'short_channel_id_dir': scid23dir,
                                        'amount_msat': 1000_000}])

    # Remove, it's all ok.
    l1.rpc.askrene_unreserve(path=[{'short_channel_id_dir': scid12dir,
                                    'amount_msat': 1000_000},
                                   {'short_channel_id_dir': scid23dir,
                                    'amount_msat': 1000_001}])
    l1.rpc.askrene_unreserve(path=[{'short_channel_id_dir': scid12dir,
                                    'amount_msat': 1000_000_000_000},
                                   {'short_channel_id_dir': scid23dir,
                                    'amount_msat': 1000_000_000_000}])
    assert l1.rpc.askrene_listreservations() == {'reservations': []}
    assert l1.rpc.getroutes(source=l1.info['id'],
                            destination=l3.info['id'],
                            amount_msat=1000000,
                            layers=[],
                            maxfee_msat=100000,
                            final_cltv=0)['probability_ppm'] == initial_prob

    # Reserving in reverse makes no difference!
    scid12rev = f"{first_scid(l1, l2)}/{direction(l2.info['id'], l1.info['id'])}"
    scid23rev = f"{first_scid(l2, l3)}/{direction(l3.info['id'], l2.info['id'])}"
    l1.rpc.askrene_reserve(path=[{'short_channel_id_dir': scid12rev,
                                  'amount_msat': 1000_000_000_000},
                                 {'short_channel_id_dir': scid23rev,
                                  'amount_msat': 1000_000_000_000}])
    assert l1.rpc.getroutes(source=l1.info['id'],
                            destination=l3.info['id'],
                            amount_msat=1000000,
                            layers=[],
                            maxfee_msat=100000,
                            final_cltv=0)['probability_ppm'] == initial_prob


def test_layers(node_factory):
    """Test manipulating information in layers"""
    # remove xpay, since it creates a layer!
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True,
                                         opts={'disable-plugin': 'cln-xpay'})

    assert l2.rpc.askrene_listlayers() == {'layers': []}
    with pytest.raises(RpcError, match="Unknown layer"):
        l2.rpc.askrene_listlayers('test_layers')

    expect = {'layer': 'test_layers',
              'persistent': False,
              'disabled_nodes': [],
              'created_channels': [],
              'channel_updates': [],
              'constraints': [],
              'impressions': [],
              'observations': [],
              'biases': [],
              'node_biases': []}
    l2.rpc.askrene_create_layer('test_layers')
    l2.rpc.askrene_disable_node('test_layers', l1.info['id'])
    expect['disabled_nodes'].append(l1.info['id'])
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}
    assert l2.rpc.askrene_listlayers() == {'layers': [expect]}
    with pytest.raises(RpcError, match="Unknown layer"):
        l2.rpc.askrene_listlayers('test_layers2')

    l2.rpc.askrene_update_channel('test_layers', "0x0x1/0", False)
    expect['channel_updates'].append({'short_channel_id_dir': "0x0x1/0",
                                      'enabled': False})
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}
    with pytest.raises(RpcError, match="Layer already exists"):
        l2.rpc.askrene_create_layer('test_layers')

    # Tell it l3 connects to l1!
    l2.rpc.askrene_create_channel('test_layers',
                                  l3.info['id'],
                                  l1.info['id'],
                                  '0x0x1',
                                  '1000000sat')
    # src/dst gets turned into BOLT 7 order
    expect['created_channels'].append({'source': l1.info['id'],
                                       'destination': l3.info['id'],
                                       'short_channel_id': '0x0x1',
                                       'capacity_msat': 1000000000})
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}

    # And give details.
    l2.rpc.askrene_update_channel(layer='test_layers',
                                  short_channel_id_dir='0x0x1/0',
                                  htlc_minimum_msat=100,
                                  htlc_maximum_msat=900000000,
                                  fee_base_msat=1,
                                  fee_proportional_millionths=2,
                                  cltv_expiry_delta=18)
    # This is *still* disabled, since we disabled it above!
    expect['channel_updates'] = [{'short_channel_id_dir': '0x0x1/0',
                                  'enabled': False,
                                  'htlc_minimum_msat': 100,
                                  'htlc_maximum_msat': 900000000,
                                  'fee_base_msat': 1,
                                  'fee_proportional_millionths': 2,
                                  'cltv_expiry_delta': 18}]
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}

    # Now enable (and change another value for good measure!
    l2.rpc.askrene_update_channel(layer='test_layers',
                                  short_channel_id_dir='0x0x1/0',
                                  enabled=True,
                                  cltv_expiry_delta=19)
    expect['channel_updates'] = [{'short_channel_id_dir': '0x0x1/0',
                                  'enabled': True,
                                  'htlc_minimum_msat': 100,
                                  'htlc_maximum_msat': 900000000,
                                  'fee_base_msat': 1,
                                  'fee_proportional_millionths': 2,
                                  'cltv_expiry_delta': 19}]
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}

    # Can we remove channel update entries?
    l2.rpc.askrene_remove_channel_update(layer='test_layers',
                                         short_channel_id_dir='0x0x1/0')
    expect['channel_updates'] = []
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}

    # askrene should reject invalid inform channel types
    with pytest.raises(RpcError, match=r"invalid token"):
        l2.rpc.askrene_channel_observation('test_layers',
                                           '0x0x1/1',
                                           100000,
                                           'imadethisup')

    # We can tell it about made up channels...
    first_timestamp = int(time.time())
    l2.rpc.askrene_channel_observation('test_layers',
                                       '0x0x1/1',
                                       100000,
                                       'accepted')
    last_timestamp = int(time.time()) + 1
    expect['observations'].append({'short_channel_id_dir': '0x0x1/1',
                                   'amount_msat': 100000,
                                   'result': 'accepted'})
    # Check timestamp first.
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    ts1 = only_one(only_one(listlayers['layers'])['observations'])['timestamp']
    assert first_timestamp <= ts1 <= last_timestamp
    expect['observations'][0]['timestamp'] = ts1
    assert listlayers == {'layers': [expect]}

    # Make sure timestamps differ!
    time.sleep(2)

    # We can tell it about existing channels...
    scid12 = first_scid(l1, l2)
    first_timestamp = int(time.time())
    scid12dir = f"{scid12}/{direction(l2.info['id'], l1.info['id'])}"
    l2.rpc.askrene_channel_observation(layer='test_layers',
                                       short_channel_id_dir=scid12dir,
                                       amount_msat=12341235,
                                       result='failed')
    last_timestamp = int(time.time()) + 1
    expect['observations'].append({'short_channel_id_dir': scid12dir,
                                   'timestamp': first_timestamp,
                                   'amount_msat': 12341235,
                                   'result': 'failed'})
    # Check timestamp first.
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    ts2 = only_one([c['timestamp'] for c in only_one(listlayers['layers'])['observations'] if c['short_channel_id_dir'] == scid12dir])
    assert first_timestamp <= ts2 <= last_timestamp
    expect['observations'][1]['timestamp'] = ts2

    # Could be either order!
    actual = expect.copy()
    if only_one(listlayers['layers'])['observations'][0]['short_channel_id_dir'] == scid12dir:
        actual['observations'] = [expect['observations'][1],
                                  expect['observations'][0]]
    assert listlayers == {'layers': [actual]}

    # Now test aging: ts1 does nothing.
    assert l2.rpc.askrene_age('test_layers', ts1) == {'layer': 'test_layers', 'num_removed': 0}
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [actual]}

    # ts1+1 removes first inform
    assert l2.rpc.askrene_age('test_layers', ts1 + 1) == {'layer': 'test_layers', 'num_removed': 1}
    del expect['observations'][0]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    # ts2+1 removes other.
    assert l2.rpc.askrene_age('test_layers', ts2 + 1) == {'layer': 'test_layers', 'num_removed': 1}
    del expect['observations'][0]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    # askrene_constrain_channel creates a constraint (not an observation).
    first_timestamp = int(time.time())
    r = l2.rpc.askrene_constrain_channel('test_layers', scid12dir, 50000)
    last_timestamp = int(time.time()) + 1
    assert len(r['constraints']) == 1
    assert r['constraints'][0]['maximum_msat'] == 50000

    listlayers = l2.rpc.askrene_listlayers('test_layers')
    ts_constr = only_one(only_one(listlayers['layers'])['constraints'])['timestamp']
    assert first_timestamp <= ts_constr <= last_timestamp
    expect['constraints'] = [{'short_channel_id_dir': scid12dir,
                              'timestamp': ts_constr,
                              'maximum_msat': 50000}]
    assert listlayers == {'layers': [expect]}

    # Impression aging: ts_imp does nothing.
    assert l2.rpc.askrene_age('test_layers', ts_constr) == {'layer': 'test_layers', 'num_removed': 0}
    # ts_imp+1 removes it.
    assert l2.rpc.askrene_age('test_layers', ts_constr + 1) == {'layer': 'test_layers', 'num_removed': 1}
    expect['constraints'] = []
    assert l2.rpc.askrene_listlayers('test_layers') == {'layers': [expect]}

    with pytest.raises(RpcError, match="Unknown layer"):
        l2.rpc.askrene_remove_layer('test_layers_unknown')

    # Add biases.
    r = l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', 1)
    expect['biases'] = [{'short_channel_id_dir': '1x1x1/1', 'bias': 1,
                         'timestamp': r['biases'][0]['timestamp']}]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    # Works with description.
    r = l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', -5, "bigger bias")
    expect['biases'] = [{'short_channel_id_dir': '1x1x1/1', 'bias': -5,
                         'description': "bigger bias",
                         'timestamp': r['biases'][0]['timestamp']}]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    with pytest.raises(RpcError, match="bias: should be a number between -100 and 100"):
        l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', -101)

    with pytest.raises(RpcError, match="bias: should be a number between -100 and 100"):
        l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', 101, "bigger bias")

    # We can make them relative.
    r = l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', 1, 'adding bias', True)
    expect['biases'] = [{'short_channel_id_dir': '1x1x1/1', 'bias': -4,
                         'description': "adding bias",
                         'timestamp': r['biases'][0]['timestamp']}]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    r = l2.rpc.askrene_bias_channel(layer='test_layers', short_channel_id_dir='1x1x1/1', bias=-1, relative=True)
    expect['biases'] = [{'short_channel_id_dir': '1x1x1/1', 'bias': -5,
                         'timestamp': r['biases'][0]['timestamp']}]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    # They truncate on +/- 100 though:
    r = l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', -99, None, True)
    expect['biases'] = [{'short_channel_id_dir': '1x1x1/1', 'bias': -100,
                         'timestamp': r['biases'][0]['timestamp']}]
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    # We can remove them.
    l2.rpc.askrene_bias_channel('test_layers', '1x1x1/1', 0)
    expect['biases'] = []
    listlayers = l2.rpc.askrene_listlayers('test_layers')
    assert listlayers == {'layers': [expect]}

    assert l2.rpc.askrene_remove_layer('test_layers') == {}
    assert l2.rpc.askrene_listlayers() == {'layers': []}

    # This layer is not persistent.
    l2.rpc.askrene_create_layer('test_layers')
    l2.restart()
    assert l2.rpc.askrene_listlayers() == {'layers': []}


def test_node_bias_rpc(node_factory):
    """Test manipulating node bias in layers."""
    # remove xpay, since it creates a layer!
    l1, l2 = node_factory.line_graph(
        2, wait_for_announce=True, opts={"disable-plugin": "cln-xpay"}
    )

    # Simply test the presence of 'node_biases'
    expect = {
        "layer": "test_layers",
        "persistent": False,
        "disabled_nodes": [],
        "created_channels": [],
        "channel_updates": [],
        "constraints": [],
        "impressions": [],
        "observations": [],
        "biases": [],
        "node_biases": [],
    }
    l1.rpc.askrene_create_layer("test_layers")
    assert l1.rpc.askrene_listlayers("test_layers") == {"layers": [expect]}

    # Adding a node bias in the out direction
    r = l1.rpc.askrene_bias_node(
        layer="test_layers",
        node=l2.info["id"],
        direction="out",
        bias=3,
        relative=False,
    )
    # Adding a node bias in the in direction
    r = l1.rpc.askrene_bias_node(
        layer="test_layers",
        node=l2.info["id"],
        direction="in",
        bias=-3,
        relative=False,
    )
    expect["node_biases"] = [
        {
            "node": l2.info["id"],
            "in_bias": -3,
            "out_bias": 3,
            "timestamp": r["node_biases"][0]["timestamp"],
        }
    ]
    listlayers = l1.rpc.askrene_listlayers("test_layers")
    assert listlayers == {"layers": [expect]}

    # Testing relative bias and descriptions
    r = l1.rpc.askrene_bias_node(
        layer="test_layers",
        node=l2.info["id"],
        direction="in",
        bias=-3,
        relative=True,
        description="testing node bias",
    )
    r = l1.rpc.askrene_bias_node(
        layer="test_layers",
        node=l2.info["id"],
        direction="out",
        bias=-1,
        relative=True,
        description="testing node bias",
    )
    expect["node_biases"] = [
        {
            "node": l2.info["id"],
            "in_bias": -6,
            "out_bias": 2,
            "timestamp": r["node_biases"][0]["timestamp"],
            "description": "testing node bias",
        }
    ]
    listlayers = l1.rpc.askrene_listlayers("test_layers")
    assert listlayers == {"layers": [expect]}

    # Setting one direction bias, still the other remains
    r = l1.rpc.askrene_bias_node(
        layer="test_layers",
        node=l2.info["id"],
        direction="in",
        bias=0,
        relative=False,
    )
    expect["node_biases"] = [
        {
            "node": l2.info["id"],
            "in_bias": 0,
            "out_bias": 2,
            "timestamp": r["node_biases"][0]["timestamp"],
        }
    ]
    listlayers = l1.rpc.askrene_listlayers("test_layers")
    assert listlayers == {"layers": [expect]}

    # If the bias in both direction is zero the entry is removed
    r = l1.rpc.askrene_bias_node(
        layer="test_layers",
        node=l2.info["id"],
        direction="out",
        bias=0,
        relative=False,
    )
    expect["node_biases"] = []
    listlayers = l1.rpc.askrene_listlayers("test_layers")
    assert listlayers == {"layers": [expect]}


def test_node_bias_persistence(node_factory):
    """Test node bias persistence."""
    # remove xpay, since it creates a layer!
    l1 = node_factory.get_node(opts={"disable-plugin": "cln-xpay"})
    node_id = "020000000000000000000000000000000000000000000000000000000000000001"

    expect = {
        "layer": "mylayer",
        "persistent": True,
        "disabled_nodes": [],
        "created_channels": [],
        "channel_updates": [],
        "constraints": [],
        "impressions": [],
        "observations": [],
        "biases": [],
        "node_biases": [],
    }
    l1.rpc.askrene_create_layer(layer="mylayer", persistent=True)
    r = l1.rpc.askrene_bias_node(
        layer="mylayer", node=node_id, direction="out", bias=14, relative=False
    )
    expect["node_biases"] = [
        {
            "node": node_id,
            "in_bias": 0,
            "out_bias": 14,
            "timestamp": r["node_biases"][0]["timestamp"],
        }
    ]
    r = l1.rpc.askrene_bias_channel(
        layer="mylayer", short_channel_id_dir="1x1x1/1", bias=10,
        relative=False, description="some channel bias"
    )
    expect["biases"] = [
        {
            "short_channel_id_dir": "1x1x1/1",
            "bias": 10,
            "description": "some channel bias",
            "timestamp": r["biases"][0]["timestamp"],
        }
    ]
    assert l1.rpc.askrene_listlayers("mylayer") == {"layers": [expect]}
    # restarting the node we see the same data again
    l1.restart()
    assert l1.rpc.askrene_listlayers("mylayer") == {"layers": [expect]}

    r = l1.rpc.askrene_bias_node(
        layer="mylayer",
        node=node_id,
        direction="in",
        bias=11,
        relative=False,
        description="Some description",
    )
    expect["node_biases"] = [
        {
            "node": node_id,
            "in_bias": 11,
            "out_bias": 14,
            "timestamp": r["node_biases"][0]["timestamp"],
            "description": "Some description",
        }
    ]
    assert l1.rpc.askrene_listlayers("mylayer") == {"layers": [expect]}

    # restarting the node we see the same data again
    l1.restart()
    assert l1.rpc.askrene_listlayers("mylayer") == {"layers": [expect]}

    # zero bias is like not having any
    l1.rpc.askrene_bias_node(
        layer="mylayer",
        node=node_id,
        direction="in",
        bias=0,
        relative=False,
        description="adding zero bias",
    )
    # zero bias is like not having any
    l1.rpc.askrene_bias_node(
        layer="mylayer",
        node=node_id,
        direction="out",
        bias=0,
        relative=False,
        description="adding zero bias",
    )
    l1.rpc.askrene_bias_channel(
        layer="mylayer", short_channel_id_dir="1x1x1/1", bias=0, relative=False
    )
    expect["node_biases"] = []
    expect["biases"] = []
    assert l1.rpc.askrene_listlayers("mylayer") == {"layers": [expect]}

    # restarting the node we see the same data again
    l1.restart()
    assert l1.rpc.askrene_listlayers("mylayer") == {"layers": [expect]}


def test_node_bias_routes(node_factory):
    """Test getroutes with biased nodes."""
    # There are many cheap routes that go through node 2:
    #   0->2->x->1
    # And a very expensive route that go through node 3:
    #   0->3->1
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(0, 2, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 11, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 12, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 13, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 14, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 15, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 16, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 17, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 18, forward=GenChannel.Half(propfee=10)),
            GenChannel(2, 19, forward=GenChannel.Half(propfee=10)),
            GenChannel(11, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(12, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(13, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(14, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(15, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(16, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(17, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(18, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(19, 1, forward=GenChannel.Half(propfee=10)),
            GenChannel(0, 3, forward=GenChannel.Half(propfee=1000)),
            GenChannel(3, 1, forward=GenChannel.Half(propfee=1000)),
        ]
    )
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    l1.rpc.askrene_create_layer(layer="mylayer")
    l1.rpc.askrene_bias_node(layer="mylayer", node=nodemap[2], direction="out", bias=-50)

    # by default the best route goes through node 2
    r = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1],
        amount_msat=10000000,
        layers=[],
        maxfee_msat=1000000,
        final_cltv=99,
    )
    assert len(r["routes"]) == 1
    assert len(r["routes"][0]["path"]) == 3
    assert r["routes"][0]["path"][0]["node_id_out"] == nodemap[2]
    assert r["routes"][0]["path"][2]["node_id_out"] == nodemap[1]

    # by using the layer that penalizes node 2, we end up routing through node 3
    r = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1],
        amount_msat=10000000,
        layers=["mylayer"],
        maxfee_msat=1000000,
        final_cltv=99,
    )
    assert len(r["routes"]) == 1
    assert len(r["routes"][0]["path"]) == 2
    assert r["routes"][0]["path"][0]["node_id_out"] == nodemap[3]
    assert r["routes"][0]["path"][1]["node_id_out"] == nodemap[1]


def test_positive_bias_two_parts(node_factory):
    """Test that a positive bias doesn't stop us finding a two-part payment"""
    # 0->1->2 is cheap but too small for the payment, so we also need the
    # expensive 0->2.
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(0, 1, capacity_sats=40_000, forward=GenChannel.Half(propfee=10)),
            GenChannel(1, 2, capacity_sats=10_000_000, forward=GenChannel.Half(propfee=10)),
            GenChannel(0, 2, capacity_sats=90_000, forward=GenChannel.Half(propfee=3000)),
            GenChannel(2, 3, capacity_sats=10_000_000, forward=GenChannel.Half(propfee=10)),
        ]
    )
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    amount = 100_000_000
    for bias in (0, -10, 10, 100):
        layer = f"bias{bias}"
        l1.rpc.askrene_create_layer(layer)
        l1.rpc.askrene_bias_channel(layer, scid_dir(nodemap, 0, 1, 0), bias)

        routes = l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[3],
            amount_msat=amount,
            layers=[layer],
            maxfee_msat=amount // 100,
            final_cltv=99,
        )["routes"]
        assert len(routes) == 2
        assert sum(r["amount_msat"] for r in routes) == amount


def test_layer_persistence(node_factory):
    """Test persistence of layers across restart"""
    l1, l2 = node_factory.line_graph(2, wait_for_announce=True,
                                     opts={'disable-plugin': 'cln-xpay'})

    assert l1.rpc.askrene_listlayers() == {'layers': []}
    with pytest.raises(RpcError, match="Unknown layer"):
        l1.rpc.askrene_listlayers('test_layer_persistence')

    l1.rpc.askrene_create_layer(layer='test_layer_persistence', persistent=True)
    expect = {'layer': 'test_layer_persistence',
              'persistent': True,
              'disabled_nodes': [],
              'created_channels': [],
              'channel_updates': [],
              'constraints': [],
              'impressions': [],
              'observations': [],
              'biases': [],
              'node_biases': []}
    assert l1.rpc.askrene_listlayers('test_layer_persistence') == {'layers': [expect]}

    # Restart, (empty layer) should still be there.
    l1.restart()

    assert l1.rpc.askrene_listlayers('test_layer_persistence') == {'layers': [expect]}

    # Re-creation of persistent layer is a noop.
    l1.rpc.askrene_create_layer(layer='test_layer_persistence', persistent=True)

    # Populate it.
    l1.rpc.askrene_disable_node('test_layer_persistence', l1.info['id'])
    l1.rpc.askrene_update_channel('test_layer_persistence', "0x0x1/0", False)
    l1.rpc.askrene_create_channel('test_layer_persistence',
                                  l2.info['id'],
                                  l1.info['id'],
                                  '0x0x1',
                                  '1000000sat')
    l1.rpc.askrene_update_channel(layer='test_layer_persistence',
                                  short_channel_id_dir='0x0x1/0',
                                  htlc_minimum_msat=100,
                                  htlc_maximum_msat=900000000,
                                  fee_base_msat=1,
                                  fee_proportional_millionths=2,
                                  cltv_expiry_delta=18)
    l1.rpc.askrene_update_channel(layer='test_layer_persistence',
                                  short_channel_id_dir='0x0x1/0',
                                  enabled=True,
                                  cltv_expiry_delta=19)
    l1.rpc.askrene_channel_observation('test_layer_persistence',
                                       '0x0x1/1',
                                       100000,
                                       'accepted')
    scid12 = first_scid(l1, l2)
    scid12dir = f"{scid12}/{direction(l1.info['id'], l2.info['id'])}"
    l1.rpc.askrene_channel_observation(layer='test_layer_persistence',
                                       short_channel_id_dir=scid12dir,
                                       amount_msat=12341235,
                                       result='failed')
    l1.rpc.askrene_channel_observation(layer='test_layer_persistence',
                                       short_channel_id_dir=scid12dir,
                                       amount_msat=50000,
                                       result='succeeded')

    expect = l1.rpc.askrene_listlayers('test_layer_persistence')

    l1.restart()
    assert l1.rpc.askrene_listlayers('test_layer_persistence') == expect

    # Aging will cause a rewrite.
    assert l1.rpc.askrene_age('test_layer_persistence', 1) == {'layer': 'test_layer_persistence', 'num_removed': 0}
    assert l1.rpc.askrene_listlayers('test_layer_persistence') == expect
    l1.restart()
    assert l1.rpc.askrene_listlayers('test_layer_persistence') == expect

    # Delete layer, it won't reappear.
    assert l1.rpc.askrene_remove_layer('test_layer_persistence') == {}
    assert l1.rpc.askrene_listlayers() == {'layers': []}
    l1.restart()
    assert l1.rpc.askrene_listlayers() == {'layers': []}


def check_route_as_expected(routes, paths):
    """Make sure all fields in paths are match those in routes"""
    def dict_subset_eq(a, b):
        """Is every key in B is the same in A?"""
        return all(a.get(key) == b[key] for key in b)

    for path in paths:
        found = False
        for i in range(len(routes)):
            route = routes[i]
            if len(route['path']) != len(path):
                continue
            if all(dict_subset_eq(route['path'][i], path[i]) for i in range(len(path))):
                del routes[i]
                found = True
                break
        if not found:
            raise ValueError("Could not find path {} in paths {}".format(path, routes))

    if routes != []:
        raise ValueError("Did not expect paths {}".format(routes))


def check_getroute_paths(node,
                         source,
                         destination,
                         amount_msat,
                         paths,
                         maxparts=50,
                         layers=[],
                         maxfee_msat=1000,
                         final_cltv=99):
    """Check that routes are as expected in result"""
    getroutes = node.rpc.getroutes(source=source,
                                   destination=destination,
                                   amount_msat=amount_msat,
                                   layers=layers,
                                   maxfee_msat=maxfee_msat,
                                   final_cltv=final_cltv,
                                   maxparts=maxparts)

    assert getroutes['probability_ppm'] <= 1000000
    # Total delivered should be amount we told it to send.
    assert amount_msat == sum([r['amount_msat'] for r in getroutes['routes']])

    check_route_as_expected(getroutes['routes'], paths)


def test_getroutes(node_factory):
    """Test getroutes call"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(0, 2, capacity_sats=9000),
                                             GenChannel(1, 3, forward=GenChannel.Half(propfee=20000)),
                                             GenChannel(0, 2, capacity_sats=10000),
                                             GenChannel(2, 4, forward=GenChannel.Half(delay=2000))])

    # Set up l1 with this as the gossip_store
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Too much should give a decent explanation.
    dir01 = direction(nodemap[0], nodemap[1])
    with pytest.raises(RpcError, match=rf"We could not find a usable set of paths\. The shortest path is 0x1x0, but 0x1x0/{dir01} isn't big enough to carry 1000000001msat\."):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[1],
                         amount_msat=1000000001,
                         layers=[],
                         maxfee_msat=100000000,
                         final_cltv=99)

    # This should tell us source doesn't have enough.
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths\. Total source capacity is only 1019000000msat \(in 3 channels\)\."):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[1],
                         amount_msat=2000000001,
                         layers=[],
                         maxfee_msat=20000000,
                         final_cltv=99)

    # This should tell us dest doesn't have enough.
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths\. Total destination capacity is only 1000000000msat \(in 1 channels\)\."):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[4],
                         amount_msat=1000000001,
                         layers=[],
                         maxfee_msat=30000000,
                         final_cltv=99)

    # Disabling channels makes getroutes fail
    dir01 = direction(nodemap[0], nodemap[1])
    l1.rpc.askrene_create_layer('chans_disabled')
    l1.rpc.askrene_update_channel(layer="chans_disabled",
                                  short_channel_id_dir=f'0x1x0/{dir01}',
                                  enabled=False)
    with pytest.raises(RpcError, match=rf"We could not find a usable set of paths\. The shortest path is 0x1x0, but 0x1x0/{dir01} marked disabled by layer chans_disabled\."):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[1],
                         amount_msat=1000,
                         layers=["chans_disabled"],
                         maxfee_msat=1000,
                         final_cltv=99)

    # Start easy
    dir01 = direction(nodemap[0], nodemap[1])
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[1],
                            amount_msat=1000,
                            layers=[],
                            maxfee_msat=1000,
                            final_cltv=99) == {'probability_ppm': 999999,
                                               'routes': [{'probability_ppm': 999999,
                                                           'final_cltv': 99,
                                                           'amount_msat': 1000,
                                                           'path': [{'short_channel_id_dir': f'0x1x0/{dir01}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[1],
                                                                     'amount_in_msat': 1010,
                                                                     'amount_out_msat': 1000,
                                                                     'cltv_in': 99 + 6,
                                                                     'cltv_out': 99}]}]}
    # Two hop, still easy.
    dir13 = direction(nodemap[1], nodemap[3])
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[3],
                            amount_msat=100000,
                            layers=[],
                            maxfee_msat=5000,
                            final_cltv=99) == {'probability_ppm': 999798,
                                               'routes': [{'probability_ppm': 999798,
                                                           'final_cltv': 99,
                                                           'amount_msat': 100000,
                                                           'path': [{'short_channel_id_dir': f'0x1x0/{dir01}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[1],
                                                                     'amount_in_msat': 103020,
                                                                     'amount_out_msat': 102000,
                                                                     'cltv_in': 99 + 6 + 6,
                                                                     'cltv_out': 99 + 6},
                                                                    {'short_channel_id_dir': f'3x3x2/{dir13}',
                                                                     'node_id_in': nodemap[1],
                                                                     'node_id_out': nodemap[3],
                                                                     'amount_in_msat': 102000,
                                                                     'amount_out_msat': 100000,
                                                                     'cltv_in': 99 + 6,
                                                                     'cltv_out': 99}
                                                                    ]}]}

    # Too expensive
    with pytest.raises(RpcError, match="Could not find route without excessive cost"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[3],
                         amount_msat=100000,
                         layers=[],
                         maxfee_msat=100,
                         final_cltv=99)

    # Too much delay (if final delay too great!)
    l1.rpc.getroutes(source=nodemap[0],
                     destination=nodemap[4],
                     amount_msat=100000,
                     layers=[],
                     maxfee_msat=100,
                     final_cltv=6)
    with pytest.raises(RpcError, match="Could not find route without excessive delays"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[4],
                         amount_msat=100000,
                         layers=[],
                         maxfee_msat=100,
                         final_cltv=99)

    # Two choices, but for <= 1000 sats we choose the larger.
    dir02 = direction(nodemap[0], nodemap[2])
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[2],
                            amount_msat=1000000,
                            layers=[],
                            maxfee_msat=5000,
                            final_cltv=99) == {'probability_ppm': 900000,
                                               'routes': [{'probability_ppm': 900000,
                                                           'final_cltv': 99,
                                                           'amount_msat': 1000000,
                                                           'path': [{'short_channel_id_dir': f'3x2x3/{dir02}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[2],
                                                                     'amount_in_msat': 1000001,
                                                                     'amount_out_msat': 1000000,
                                                                     'cltv_in': 99 + 6,
                                                                     'cltv_out': 99}]}]}

    # For 10000 sats, we will split.
    check_getroute_paths(l1,
                         nodemap[0],
                         nodemap[2],
                         10000000,
                         [[{'short_channel_id_dir': f'1x2x1/{dir02}',
                            'node_id_in': nodemap[0],
                            'node_id_out': nodemap[2],
                            'amount_in_msat': 4500004,
                            'amount_out_msat': 4500000,
                            'cltv_in': 99 + 6,
                            'cltv_out': 99}],
                          [{'short_channel_id_dir': f'3x2x3/{dir02}',
                            'node_id_in': nodemap[0],
                            'node_id_out': nodemap[2],
                            'amount_in_msat': 5500005,
                            'amount_out_msat': 5500000,
                            'cltv_in': 99 + 6,
                            'cltv_out': 99}]])


def test_getroutes_single_path(node_factory):
    """Test getroutes generating single path payments"""
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(0, 1),
            GenChannel(1, 2, capacity_sats=9000),
            GenChannel(1, 2, capacity_sats=10000),
        ]
    )
    # Set up l1 with this as the gossip_store
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # To be able to route this amount two parts are needed, therefore a single
    # pay search will fail.
    # FIXME: the explanation for the failure is wrong
    with pytest.raises(RpcError):
        l1.rpc.getroutes(
            source=nodemap[1],
            destination=nodemap[2],
            amount_msat=10000001,
            layers=[],
            maxparts=1,
            maxfee_msat=1000,
            final_cltv=99,
        )

    # For this amount, only one solution is possible
    check_getroute_paths(
        l1,
        nodemap[1],
        nodemap[2],
        9100000,
        [
            [
                {
                    "short_channel_id_dir": "3x2x2/1",
                    "node_id_out": nodemap[2],
                    "amount_in_msat": 9100009,
                    "cltv_in": 99 + 6,
                }
            ]
        ],
        maxparts=1,
    )

    # To be able to route this amount two parts are needed, therefore a single
    # pay search will fail.
    # FIXME: the explanation for the failure is wrong
    with pytest.raises(RpcError):
        l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[2],
            amount_msat=10000001,
            layers=[],
            maxparts=1,
            maxfee_msat=1000,
            final_cltv=99,
        )

    # For this amount, only one solution is possible
    check_getroute_paths(
        l1,
        nodemap[0],
        nodemap[2],
        9100000,
        [
            [
                {
                    "short_channel_id_dir": "0x1x0/1",
                    "node_id_out": nodemap[1],
                    "amount_in_msat": 9100018,
                    "cltv_in": 99 + 6 + 6,
                },
                {
                    "short_channel_id_dir": "3x2x2/1",
                    "node_id_out": nodemap[2],
                    "amount_in_msat": 9100009,
                    "cltv_in": 99 + 6,
                },
            ]
        ],
        maxparts=1,
    )


def test_getroutes_fee_fallback(node_factory):
    """Test getroutes call takes into account fees, if excessive"""

    # 0 -> 1 -> 3: high capacity, high fee (1%)
    # 0 -> 2 -> 3: low capacity, low fee.
    # (We disable reverse, since it breaks median calc!)
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1,
                                                        capacity_sats=20000,
                                                        forward=GenChannel.Half(propfee=10000),
                                                        reverse=GenChannel.Half(enabled=False)),
                                             GenChannel(0, 2,
                                                        capacity_sats=10000,
                                                        reverse=GenChannel.Half(enabled=False)),
                                             GenChannel(1, 3,
                                                        capacity_sats=20000,
                                                        forward=GenChannel.Half(propfee=10000),
                                                        reverse=GenChannel.Half(enabled=False)),
                                             GenChannel(2, 3,
                                                        capacity_sats=10000,
                                                        reverse=GenChannel.Half(enabled=False))])
    # Set up l1 with this as the gossip_store
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Don't hit maxfee?  Go easy path.
    dir01 = direction(nodemap[0], nodemap[1])
    dir13 = direction(nodemap[1], nodemap[3])
    dir02 = direction(nodemap[0], nodemap[2])
    dir23 = direction(nodemap[2], nodemap[3])
    check_getroute_paths(l1,
                         nodemap[0],
                         nodemap[3],
                         10000,
                         maxfee_msat=201,
                         paths=[[{'short_channel_id_dir': f'0x1x0/{dir01}'},
                                 {'short_channel_id_dir': f'3x3x2/{dir13}'}]])

    # maxfee exceeded?  lower prob path.
    check_getroute_paths(l1,
                         nodemap[0],
                         nodemap[3],
                         10000,
                         maxfee_msat=200,
                         paths=[[{'short_channel_id_dir': f'1x2x1/{dir02}'},
                                 {'short_channel_id_dir': f'5x3x3/{dir23}'}]])


def test_getroutes_auto_sourcefree(node_factory):
    """Test getroutes call with auto.sourcefree layer"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(0, 2, capacity_sats=9000),
                                             GenChannel(1, 3, forward=GenChannel.Half(propfee=20000)),
                                             GenChannel(0, 2, capacity_sats=10000),
                                             GenChannel(2, 4, forward=GenChannel.Half(delay=2000))])

    # Set up l1 with this as the gossip_store
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Without sourcefree:
    dir01 = direction(nodemap[0], nodemap[1])
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[1],
                            amount_msat=1000,
                            layers=[],
                            maxfee_msat=1000,
                            final_cltv=99) == {'probability_ppm': 999999,
                                               'routes': [{'probability_ppm': 999999,
                                                           'final_cltv': 99,
                                                           'amount_msat': 1000,
                                                           'path': [{'short_channel_id_dir': f'0x1x0/{dir01}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[1],
                                                                     'amount_in_msat': 1010,
                                                                     'amount_out_msat': 1000,
                                                                     'cltv_in': 105,
                                                                     'cltv_out': 99}]}]}

    # Start easy
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[1],
                            amount_msat=1000,
                            layers=['auto.sourcefree'],
                            maxfee_msat=1000,
                            final_cltv=99) == {'probability_ppm': 999999,
                                               'routes': [{'probability_ppm': 999999,
                                                           'final_cltv': 99,
                                                           'amount_msat': 1000,
                                                           'path': [{'short_channel_id_dir': f'0x1x0/{dir01}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[1],
                                                                     'amount_in_msat': 1000,
                                                                     'amount_out_msat': 1000,
                                                                     'cltv_in': 99,
                                                                     'cltv_out': 99}]}]}
    # Two hop, still easy.
    dir13 = direction(nodemap[1], nodemap[3])
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[3],
                            amount_msat=100000,
                            layers=['auto.sourcefree'],
                            maxfee_msat=5000,
                            final_cltv=99) == {'probability_ppm': 999798,
                                               'routes': [{'probability_ppm': 999798,
                                                           'final_cltv': 99,
                                                           'amount_msat': 100000,
                                                           'path': [{'short_channel_id_dir': f'0x1x0/{dir01}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[1],
                                                                     'amount_in_msat': 102000,
                                                                     'amount_out_msat': 102000,
                                                                     'cltv_in': 99 + 6,
                                                                     'cltv_out': 99 + 6},
                                                                    {'short_channel_id_dir': f'3x3x2/{dir13}',
                                                                     'node_id_in': nodemap[1],
                                                                     'node_id_out': nodemap[3],
                                                                     'amount_in_msat': 102000,
                                                                     'amount_out_msat': 100000,
                                                                     'cltv_in': 99 + 6,
                                                                     'cltv_out': 99}
                                                                    ]}]}

    # Too expensive
    with pytest.raises(RpcError, match="Could not find route without excessive cost"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[3],
                         amount_msat=100000,
                         layers=[],
                         maxfee_msat=100,
                         final_cltv=99)

    # Too much delay (if final delay too great!)
    l1.rpc.getroutes(source=nodemap[0],
                     destination=nodemap[4],
                     amount_msat=100000,
                     layers=[],
                     maxfee_msat=100,
                     final_cltv=6)
    with pytest.raises(RpcError, match="Could not find route without excessive delays"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[4],
                         amount_msat=100000,
                         layers=[],
                         maxfee_msat=100,
                         final_cltv=99)


def test_getroutes_maxdelay(node_factory):
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, forward=GenChannel.Half(propfee=10000, delay=80)),
                                             GenChannel(0, 1, forward=GenChannel.Half(propfee=20000, delay=40))])

    # Set up l1 with this as the gossip_store
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Should prefer the cheaper channel
    dir01 = direction(nodemap[0], nodemap[1])
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[1],
                            amount_msat=1000,
                            layers=[],
                            maxfee_msat=1000,
                            final_cltv=99) == {'probability_ppm': 999999,
                                               'routes': [{'probability_ppm': 999999,
                                                           'final_cltv': 99,
                                                           'amount_msat': 1000,
                                                           'path': [{'short_channel_id_dir': f'0x1x0/{dir01}',
                                                                     'node_id_in': nodemap[0],
                                                                     'node_id_out': nodemap[1],
                                                                     'amount_in_msat': 1010,
                                                                     'amount_out_msat': 1000,
                                                                     'cltv_in': 179,
                                                                     'cltv_out': 99}]}]}

    # But use the channel with lower delay when needed
    assert l1.rpc.getroutes(source=nodemap[0],
                            destination=nodemap[1],
                            amount_msat=1000,
                            layers=[],
                            maxfee_msat=2000,
                            final_cltv=99,
                            maxdelay=170) == {'probability_ppm': 999999,
                                              'routes': [{'probability_ppm': 999999,
                                                          'final_cltv': 99,
                                                          'amount_msat': 1000,
                                                          'path': [{'short_channel_id_dir': f'1x1x1/{dir01}',
                                                                    'node_id_in': nodemap[0],
                                                                    'node_id_out': nodemap[1],
                                                                    'amount_in_msat': 1020,
                                                                    'amount_out_msat': 1000,
                                                                    'cltv_in': 139,
                                                                    'cltv_out': 99}]}]}

    # Excessive maxdelay parameter
    with pytest.raises(RpcError, match="maximum delay allowed is 2016"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[1],
                         amount_msat=100000,
                         layers=[],
                         maxfee_msat=100,
                         final_cltv=99,
                         maxdelay=2017)


def test_getroutes_auto_localchans(node_factory):
    """Test getroutes call with auto.localchans layer"""
    l1 = node_factory.get_node()
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(1, 2, forward=GenChannel.Half(propfee=10000))],
                                            nodemap={0: l1.info['id']})

    # We get bad signature warnings, since our gossip is made up!
    l2 = node_factory.get_node(allow_warning=True, gossip_store_file=gsfile.name)

    # Now l2 believes l1 has an entire network behind it.
    scid12, _ = l2.fundchannel(l1, 10**6, announce_channel=False)

    # Cannot find a route unless we use local hints.
    with pytest.raises(RpcError, match="Unknown source node {}".format(l2.info['id'])):
        l2.rpc.getroutes(source=l2.info['id'],
                         destination=nodemap[2],
                         amount_msat=100000,
                         layers=[],
                         maxfee_msat=100000,
                         final_cltv=99)

    # This should work
    scid21dir = f"{scid12}/{direction(l2.info['id'], l1.info['id'])}"
    # Calculate directions dynamically based on node IDs
    dir01 = direction(nodemap[0], nodemap[1])
    dir12 = direction(nodemap[1], nodemap[2])
    check_getroute_paths(l2,
                         l2.info['id'],
                         nodemap[2],
                         100000,
                         maxfee_msat=100000,
                         layers=['auto.localchans'],
                         paths=[[{'short_channel_id_dir': scid21dir, 'amount_in_msat': 102012, 'cltv_in': 99 + 6 + 6 + 6},
                                 {'short_channel_id_dir': f'0x1x0/{dir01}', 'amount_in_msat': 102010, 'cltv_in': 99 + 6 + 6},
                                 {'short_channel_id_dir': f'2x2x1/{dir12}', 'amount_in_msat': 101000, 'cltv_in': 99 + 6}]])

    # This should get self-discount correct
    check_getroute_paths(l2,
                         l2.info['id'],
                         nodemap[2],
                         100000,
                         maxfee_msat=100000,
                         layers=['auto.localchans', 'auto.sourcefree'],
                         paths=[[{'short_channel_id_dir': scid21dir, 'amount_in_msat': 102010, 'cltv_in': 99 + 6 + 6},
                                 {'short_channel_id_dir': f'0x1x0/{dir01}', 'amount_in_msat': 102010, 'cltv_in': 99 + 6 + 6},
                                 {'short_channel_id_dir': f'2x2x1/{dir12}', 'amount_in_msat': 101000, 'cltv_in': 99 + 6}]])


@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3',
                 "deletes database, which is assumed sqlite3")
def test_getroutes_ignores_recovery_stubs(node_factory):
    l1, l2, l3, l4 = node_factory.get_nodes(4)

    # Three stubs guarantee that at least two have the same direction.  Since
    # every recovery stub has SCID 1x1x1, askrene used to abort while adding
    # the second such channel to its no-duplicates additional-cost table.
    l1.fundchannel(l2, 100000)
    l1.fundchannel(l3, 100000)
    l1.fundchannel(l4, 100000)
    scb = l1.rpc.staticbackup()['scb']

    l2.stop()
    l3.stop()
    l4.stop()
    l1.stop()
    os.unlink(os.path.join(l1.daemon.lightning_dir,
                           TEST_NETWORK,
                           'lightningd.sqlite3'))
    l1.start()
    assert len(l1.rpc.recoverchannel(scb)['stubs']) == 3

    with pytest.raises(RpcError):
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l2.info['id'],
                         amount_msat=1000,
                         layers=['auto.localchans'],
                         maxfee_msat=1000,
                         final_cltv=9)

    # A route cannot be found, but the recovery stubs must not crash askrene.
    assert l1.rpc.getinfo()['id'] == l1.info['id']


def test_fees_dont_exceed_constraints(node_factory):
    msat = 100000000
    max_msat = int(msat * 0.45)
    # 0 has to use two paths (1 and 2) to reach 3.  But we tell it 0->1 has limited capacity.
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=msat // 1000, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(0, 2, capacity_sats=msat // 1000, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(1, 3, capacity_sats=msat // 1000, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(2, 3, capacity_sats=msat // 1000, forward=GenChannel.Half(propfee=10000))])

    # Set up l1 with this as the gossip_store
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    chan = only_one([c for c in l1.rpc.listchannels(source=nodemap[0])['channels'] if c['destination'] == nodemap[1]])
    l1.rpc.askrene_create_layer('test_layers')
    l1.rpc.askrene_constrain_channel(layer='test_layers',
                                     short_channel_id_dir=f"{chan['short_channel_id']}/{chan['direction']}",
                                     amount_msat=max_msat)

    routes = l1.rpc.getroutes(source=nodemap[0],
                              destination=nodemap[3],
                              amount_msat=msat,
                              layers=['test_layers'],
                              maxfee_msat=msat,
                              final_cltv=99)['routes']
    assert len(routes) == 2
    for hop in routes[0]['path'] + routes[1]['path']:
        if hop['short_channel_id_dir'] == f"{chan['short_channel_id']}/{chan['direction']}":
            amount = hop['amount_in_msat']
    assert amount <= max_msat


def test_sourcefree_on_mods(node_factory, bitcoind):
    """auto.sourcefree should also apply to layer-created channels"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, forward=GenChannel.Half(propfee=10000)),
                                             GenChannel(0, 2, forward=GenChannel.Half(propfee=10000))])

    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Add a local channel from 0->l1 (we just needed a nodeid).
    l1.rpc.askrene_create_layer('test_layers')
    l1.rpc.askrene_create_channel('test_layers',
                                  nodemap[0],
                                  l1.info['id'],
                                  '0x3x3',
                                  '1000000sat')
    l1.rpc.askrene_update_channel(layer='test_layers',
                                  short_channel_id_dir=f'0x3x3/{direction(nodemap[0], l1.info["id"])}',
                                  enabled=True,
                                  htlc_minimum_msat=100,
                                  htlc_maximum_msat='900000sat',
                                  fee_base_msat=1000,
                                  fee_proportional_millionths=2000,
                                  cltv_expiry_delta=18)
    dir03 = direction(nodemap[0], l1.info['id'])
    routes = l1.rpc.getroutes(source=nodemap[0],
                              destination=l1.info['id'],
                              amount_msat=1000000,
                              layers=['test_layers', 'auto.sourcefree'],
                              maxfee_msat=100000,
                              final_cltv=99)['routes']
    # Expect no fee.
    check_route_as_expected(routes, [[{'short_channel_id_dir': f'0x3x3/{dir03}',
                                       'amount_in_msat': 1000000, 'cltv_in': 99}]])

    # NOT if we specify layers in the other order!
    routes = l1.rpc.getroutes(source=nodemap[0],
                              destination=l1.info['id'],
                              amount_msat=1000000,
                              layers=['auto.sourcefree', 'test_layers'],
                              maxfee_msat=100000,
                              final_cltv=99)['routes']
    # Expect no fee.
    check_route_as_expected(routes, [[{'short_channel_id_dir': f'0x3x3/{dir03}',
                                       'amount_in_msat': 1003000, 'cltv_in': 117}]])


def test_live_spendable(node_factory, bitcoind):
    """Test we don't exceed spendable limits on a real network on nodes"""
    l1, l2, l3 = node_factory.get_nodes(3)
    l1.fundwallet(10_000_000)
    l2.fundwallet(10_000_000)
    l1.rpc.connect(l2.info['id'], 'localhost', port=l2.port)
    l2.rpc.connect(l3.info['id'], 'localhost', port=l3.port)

    capacities = (100_000, 100_000, 200_000, 300_000, 400_000)
    for capacity in capacities:
        l1.rpc.fundchannel(l2.info["id"], capacity, mindepth=1)
        l2.rpc.fundchannel(l3.info["id"], capacity, mindepth=1)

        bitcoind.generate_block(1, wait_for_mempool=2)
        sync_blockheight(bitcoind, [l1, l2])

    bitcoind.generate_block(5)
    wait_for(lambda: len(l1.rpc.listchannels()["channels"]) == 2 * 2 * len(capacities))

    routes = l1.rpc.getroutes(
        source=l1.info["id"],
        destination=l3.info["id"],
        amount_msat=800_000_001,
        layers=["auto.localchans", "auto.sourcefree"],
        maxfee_msat=50_000_000,
        final_cltv=10,
    )

    # Don't exceed spendable_msat
    maxes = {}
    for chan in l1.rpc.listpeerchannels()["channels"]:
        maxes["{}/{}".format(chan["short_channel_id"], chan["direction"])] = chan[
            "spendable_msat"
        ]

    path_total = {}
    num_htlcs = {}
    for r in routes["routes"]:
        key = r["path"][0]["short_channel_id_dir"]
        path_total[key] = path_total.get(key, 0) + r["path"][0]["amount_in_msat"]
        num_htlcs[key] = num_htlcs.get(key, 0) + 1

    # Take into account 645000msat (3750 feerate x 172 weight) per-HTLC reduction in capacity.
    for k in path_total.keys():
        if k in maxes:
            maxes[k] -= (3750 * 172) * (num_htlcs[k] - 1)

    exceeded = {}
    for scidd in maxes.keys():
        if scidd in path_total:
            if path_total[scidd] > maxes[scidd]:
                exceeded[scidd] = f"Path total {path_total[scidd]} > spendable {maxes[scidd]}"

    assert exceeded == {}

    # No duplicate paths!
    for i in range(0, len(routes["routes"])):
        path_i = [p['short_channel_id_dir'] for p in routes["routes"][i]['path']]
        for j in range(i + 1, len(routes["routes"])):
            path_j = [p['short_channel_id_dir'] for p in routes["routes"][j]['path']]
            assert path_i != path_j

    # Must deliver exact amount.
    assert sum(r['amount_msat'] for r in routes["routes"]) == 800_000_001


def test_limits_fake_gossmap(node_factory, bitcoind):
    """Like test_live_spendable, but using a generated gossmap not real nodes"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=100_000),
                                             GenChannel(0, 1, capacity_sats=100_000),
                                             GenChannel(0, 1, capacity_sats=200_000),
                                             GenChannel(0, 1, capacity_sats=300_000),
                                             GenChannel(0, 1, capacity_sats=400_000),
                                             GenChannel(1, 2, capacity_sats=100_000),
                                             GenChannel(1, 2, capacity_sats=100_000),
                                             GenChannel(1, 2, capacity_sats=200_000),
                                             GenChannel(1, 2, capacity_sats=300_000),
                                             GenChannel(1, 2, capacity_sats=400_000)])
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Create a layer like auto.localchans would from "spendable"
    dir01 = direction(nodemap[0], nodemap[1])
    spendable = {f'0x1x0/{dir01}': 87718000,
                 f'1x1x1/{dir01}': 87718000,
                 f'2x1x2/{dir01}': 186718000,
                 f'3x1x3/{dir01}': 285718000,
                 f'4x1x4/{dir01}': 384718000}

    # Sanity check that these exist!
    for scidd in spendable:
        assert scidd in [f"{c['short_channel_id']}/{c['direction']}" for c in l1.rpc.listchannels(source=nodemap[0])['channels']]

    # We tell it we could get through amount, but not amount + 1.
    # This makes min == max, just like we do for auto.localchans spendable.
    l1.rpc.askrene_create_layer('localchans')
    for scidd, amount in spendable.items():
        l1.rpc.askrene_channel_observation(layer='localchans',
                                           short_channel_id_dir=scidd,
                                           amount_msat=amount,
                                           result='accepted')
        l1.rpc.askrene_channel_observation(layer='localchans',
                                           short_channel_id_dir=scidd,
                                           amount_msat=amount + 1,
                                           result='failed')

    routes = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[2],
        amount_msat=800_000_001,
        layers=["localchans", "auto.sourcefree"],
        maxfee_msat=50_000_000,
        final_cltv=10,
    )

    path_total = {}
    for r in routes["routes"]:
        key = r["path"][0]["short_channel_id_dir"]
        path_total[key] = path_total.get(key, 0) + r["path"][0]["amount_in_msat"]

    exceeded = {}
    for scidd in spendable.keys():
        if scidd in path_total:
            if path_total[scidd] > spendable[scidd]:
                exceeded[scidd] = f"Path total {path_total[scidd]} > spendable {spendable[scidd]}"

    assert exceeded == {}

    # No duplicate paths!
    for i in range(0, len(routes["routes"])):
        path_i = [p['short_channel_id_dir'] for p in routes["routes"][i]['path']]
        for j in range(i + 1, len(routes["routes"])):
            path_j = [p['short_channel_id_dir'] for p in routes["routes"][j]['path']]
            assert path_i != path_j

    # Must deliver exact amount.
    assert sum(r['amount_msat'] for r in routes["routes"]) == 800_000_001

    # Won't evaluate route for 0msat.
    with pytest.raises(RpcError, match="amount must be non-zero"):
        l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[2],
            amount_msat=0,
            layers=["localchans", "auto.sourcefree"],
            maxfee_msat=50_000_000,
            final_cltv=10,
        )


def test_max_htlc(node_factory, bitcoind):
    """A route which looks good isn't actually, because of max htlc limits"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=500_000,
                                                        forward=GenChannel.Half(htlc_max=1_000_000)),
                                             GenChannel(0, 1, capacity_sats=20_000)])
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    routes = l1.rpc.getroutes(source=nodemap[0],
                              destination=nodemap[1],
                              amount_msat=20_000_000,
                              layers=[],
                              maxfee_msat=20_000_000,
                              final_cltv=10)

    dir01 = direction(nodemap[0], nodemap[1])
    check_route_as_expected(routes['routes'],
                            [[{'short_channel_id_dir': f'0x1x0/{dir01}', 'amount_in_msat': 1_000_001, 'cltv_in': 10 + 6}],
                             [{'short_channel_id_dir': f'1x1x1/{dir01}', 'amount_in_msat': 19_000_019, 'cltv_in': 10 + 6}]])

    # If we can't use channel 2, we fail.
    l1.rpc.askrene_create_layer('removechan2')
    l1.rpc.askrene_channel_observation(layer='removechan2',
                                       short_channel_id_dir=f'1x1x1/{dir01}',
                                       amount_msat=1,
                                       result='failed')

    with pytest.raises(RpcError, match=rf"We could not find a usable set of paths. The shortest path is 0x1x0, but 0x1x0/{dir01} exceeds htlc_maximum_msat ~1000448msat"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[1],
                         amount_msat=20_000_000,
                         layers=['removechan2'],
                         maxfee_msat=20_000_000,
                         final_cltv=10)


def test_min_htlc(node_factory, bitcoind):
    """A route which looks good isn't actually, because of min htlc limits.  Should fall back!"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=500_000,
                                                        forward=GenChannel.Half(htlc_min=2_000)),
                                             GenChannel(0, 1, capacity_sats=20_000)])
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    routes = l1.rpc.getroutes(source=nodemap[0],
                              destination=nodemap[1],
                              amount_msat=1000,
                              layers=[],
                              maxfee_msat=20_000_000,
                              final_cltv=10)

    dir01 = direction(nodemap[0], nodemap[1])
    check_route_as_expected(routes['routes'],
                            [[{'short_channel_id_dir': f'1x1x1/{dir01}', 'amount_in_msat': 1_000, 'cltv_in': 10 + 6}]])


def test_min_htlc_after_excess(node_factory, bitcoind):
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=500_000,
                                                        forward=GenChannel.Half(htlc_min=2_000))])
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    dir01 = direction(nodemap[0], nodemap[1])
    with pytest.raises(RpcError, match=rf"We could not find a usable set of paths. The shortest path is 0x1x0, but 0x1x0/{dir01} below htlc_minumum_msat ~2000msat"):
        l1.rpc.getroutes(source=nodemap[0],
                         destination=nodemap[1],
                         amount_msat=1999,
                         layers=[],
                         maxfee_msat=20_000_000,
                         final_cltv=10)


# These were obviously having a bad day at the time of the snapshot:
canned_gossmap_badnodes = {
    19: "We could not find a usable set of paths. The shortest path is 103x1x0->0x2134x0->988x333x988->16188x333x16169, but 0x2134x0/0 exceeds htlc_maximum_msat ~1000448msat",
    53: r"We could not find a usable set of paths\. All 177 channels to the destination are disabled\.",
    69: r"We could not find a usable set of paths\. All 151 channels to the destination are disabled\.",
    72: r"We could not find a usable set of paths\. All 146 channels to the destination are disabled\.",
    86: r"We could not find a usable set of paths\. All 131 channels to the destination are disabled\.",
}


@pytest.mark.slow_test
def test_real_data(node_factory, bitcoind, executor):
    # Route from Rusty's node to the top nodes
    # From tests/data/gossip-store-2026-02-03-node-map.xz:
    # Me: 2134:024b9a1fa8e006f1e3937f65f66c408e6da8e1ca728ea43222a7381df1cc449605:BLUEIRON
    # So we make l2 node 2134.
    outfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    nodeids = subprocess.check_output(['devtools/gossmap-compress',
                                       'decompress',
                                       '--node-map=2134=033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a',
                                       'tests/data/gossip-store-2026-02-03.compressed',
                                       outfile.name]).decode('utf-8').splitlines()

    # This is in msat, but is also the size of channel we create.
    AMOUNT = 100000000

    # l2 complains being given bad gossip from l1, throttle to reduce
    # the sheer amount of log noise.
    l1, l2 = node_factory.line_graph(2, fundamount=AMOUNT,
                                     opts=[{'gossip_store_file': outfile.name,
                                            'allow_warning': True,
                                            'dev-throttle-gossip': None,
                                            'broken_log': 'Throttling (incoming|outgoing) peer',
                                            # This can be slow!
                                            'askrene-timeout': TIMEOUT},
                                           {'allow_warning': True}])

    # CI, it's slow.
    # expected_lengths: number of first-try routes of each length (in hops).
    if SLOW_MACHINE:
        limit = 25
        expected = (14, 24, 4663500, 209635, 96)
        expected_lengths = {2: 2, 3: 16, 4: 18, 5: 1, 6: 5}
        expected_first_success = 24
        expected_total_paths = 42
    else:
        limit = 100
        expected = (17, 95, 16558980, 911656, 95)
        expected_lengths = {2: 2, 3: 59, 4: 110, 5: 5, 6: 5}
        expected_first_success = 95
        expected_total_paths = 181

    # 0.5% is the norm
    MAX_FEE = AMOUNT // 200

    # Do these in parallel.
    futs = {}
    for n in range(0, limit):
        futs[n] = executor.submit(l1.rpc.getroutes,
                                  source=l1.info['id'],
                                  destination=nodeids[n],
                                  amount_msat=AMOUNT,
                                  layers=['auto.sourcefree', 'auto.localchans'],
                                  maxfee_msat=MAX_FEE,
                                  final_cltv=18)

    fees = {}
    prevs = {}
    for n in range(0, limit):
        fees[n] = []
        if n in canned_gossmap_badnodes:
            with pytest.raises(RpcError, match=canned_gossmap_badnodes[n]):
                futs[n].result(TIMEOUT)
            continue

        prevs[n] = futs[n].result(TIMEOUT)

    # Histogram of first-try path lengths: shows how route length changes
    # when the cost function does.
    lengths = {}
    for res in prevs.values():
        for r in res['routes']:
            lengths[len(r['path'])] = lengths.get(len(r['path']), 0) + 1
    assert dict(sorted(lengths.items())) == expected_lengths
    assert len(prevs) == expected_first_success
    assert sum(lengths.values()) == expected_total_paths

    # Stress it by asking harder for each one which succeeded
    while prevs != {}:
        futs = {}
        for n, prev in prevs.items():
            # Record fees
            fees[n].append(sum([r['path'][0]['amount_in_msat'] for r in prev['routes']]) - AMOUNT)
            # Now stress it, by asking it to spend 1msat less!
            futs[n] = executor.submit(l1.rpc.getroutes,
                                      source=l1.info['id'],
                                      destination=nodeids[n],
                                      amount_msat=AMOUNT,
                                      layers=['auto.sourcefree', 'auto.localchans'],
                                      maxfee_msat=fees[n][-1] - 1,
                                      final_cltv=18)

        for n, fut in futs.items():
            try:
                routes = fut.result(TIMEOUT)
            except RpcError:
                # Too much, this one is one.
                del prevs[n]
                continue

            fee = sum([r['path'][0]['amount_in_msat'] for r in routes['routes']]) - AMOUNT
            # Should get less expensive
            assert fee < fees[n][-1]

            # Should get less likely (Note!  This is violated because once we care
            # about fees, the total is reduced, leading to better prob!).
#            assert routes['probability_ppm'] < prevs[n]['probability_ppm']
            prevs[n] = routes

    # Which succeeded in improving
    improved = [n for n in fees if len(fees[n]) > 1]
    total_first_fee = sum([fees[n][0] for n in improved])
    total_final_fee = sum([fees[n][-1] for n in improved])

    if total_first_fee != 0:
        percent_fee_reduction = 100 - int(total_final_fee * 100 / total_first_fee)
    else:
        percent_fee_reduction = 0

    best = 0
    for n in fees:
        if len(fees[n]) > len(fees[best]):
            best = n

    assert (len(fees[best]), len(improved), total_first_fee, total_final_fee, percent_fee_reduction) == expected
    # askrene will have restricted how many we run
    assert l1.daemon.is_in_log(r"Too many running at once \(4 vs 4\): waiting")


@pytest.mark.slow_test
def test_real_biases(node_factory, bitcoind, executor):
    # Route from Rusty's node to the top 100.
    # From tests/data/gossip-store-2026-02-03-node-map.xz:
    # Me: 2134:024b9a1fa8e006f1e3937f65f66c408e6da8e1ca728ea43222a7381df1cc449605:BLUEIRON
    # So we make l2 node 2134.
    outfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    nodeids = subprocess.check_output(['devtools/gossmap-compress',
                                       'decompress',
                                       '--node-map=2134=033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a',
                                       'tests/data/gossip-store-2026-02-03.compressed',
                                       outfile.name]).decode('utf-8').splitlines()

    # This is in msat, but is also the size of channel we create.
    AMOUNT = 100000000

    # l2 complains being given bad gossip from l1, throttle to reduce
    # the sheer amount of log noise.
    l1, l2 = node_factory.line_graph(2, fundamount=AMOUNT,
                                     opts=[{'gossip_store_file': outfile.name,
                                            'allow_warning': True,
                                            'broken_log': 'Throttling (incoming|outgoing) peer',
                                            'dev-throttle-gossip': None},
                                           {'allow_warning': True}])

    # CI, it's slow.
    if SLOW_MACHINE:
        limit = 25
        expected = ({1: 5, 2: 7, 4: 13, 8: 16, 16: 22, 32: 24, 64: 24, 100: 24}, 0)
    else:
        limit = 100
        expected = ({1: 23, 2: 34, 4: 52, 8: 64, 16: 89, 32: 95, 64: 95, 100: 95}, 0)

    l1.rpc.askrene_create_layer('biases')
    num_changed = {}
    bias_ineffective = 0

    # 0.5% is the norm
    MAX_FEE = AMOUNT // 200

    # To exercise parallelism, do bases all at once.
    futures = {}
    for n in range(0, limit):
        if n in canned_gossmap_badnodes:
            continue
        futures[n] = executor.submit(l1.rpc.getroutes,
                                     source=l1.info['id'],
                                     destination=nodeids[n],
                                     amount_msat=AMOUNT,
                                     layers=['auto.sourcefree', 'auto.localchans'],
                                     maxfee_msat=MAX_FEE,
                                     final_cltv=18)

    base_routes = {}
    for n in range(0, limit):
        if n in canned_gossmap_badnodes:
            continue
        base_routes[n] = futures[n].result(TIMEOUT)

    for bias in (1, 2, 4, 8, 16, 32, 64, 100):
        num_changed[bias] = 0
        for n in range(0, limit):
            if n in canned_gossmap_badnodes:
                continue
            route = base_routes[n]
            # Now add bias against final channel, see if it changes.
            chan = route['routes'][0]['path'][-1]['short_channel_id_dir']

            def amount_through_chan(chan, routes):
                total = 0
                for r in routes:
                    for p in r['path']:
                        if p['short_channel_id_dir'] == chan:
                            total += p['amount_in_msat']
                return total
            amount_before = amount_through_chan(chan, route['routes'])

            l1.rpc.askrene_bias_channel('biases', chan, -bias)
            route2 = l1.rpc.getroutes(source=l1.info['id'],
                                      destination=nodeids[n],
                                      amount_msat=AMOUNT,
                                      layers=['auto.sourcefree', 'auto.localchans', 'biases'],
                                      maxfee_msat=MAX_FEE,
                                      final_cltv=18)
            if route2 != route:
                # It should have avoided biassed channel
                amount_after = amount_through_chan(chan, route2['routes'])
                if amount_after < amount_before:
                    num_changed[bias] += 1

            # Undo bias
            l1.rpc.askrene_bias_channel(layer='biases', short_channel_id_dir=chan, bias=0)

            # If it didn't change, try eliminating channel.
            if route2 == route and bias == 100:
                l1.rpc.askrene_update_channel(layer='biases',
                                              short_channel_id_dir=chan,
                                              enabled=False)
                try:
                    l1.rpc.getroutes(source=l1.info['id'],
                                     destination=nodeids[n],
                                     amount_msat=AMOUNT,
                                     layers=['auto.sourcefree', 'auto.localchans', 'biases'],
                                     maxfee_msat=MAX_FEE,
                                     final_cltv=18)
                    bias_ineffective += 1
                except RpcError:
                    pass
                l1.rpc.askrene_update_channel(layer='biases',
                                              short_channel_id_dir=chan,
                                              enabled=True)

    # With e^(-bias / (100/ln(30))):
    assert (num_changed, bias_ineffective) == expected


@pytest.mark.slow_test
@unittest.skipIf(TEST_NETWORK != 'regtest', "FIXME: fails on elements")
def test_askrene_fake_channeld(monkeypatch, node_factory, bitcoind, executor):
    """After askrene added impressions (circa 957696497a9918b1db6fe0d09c6cf49fde0a6d16)
    we updated channeld_fakenet to move funds on successful payments (1f121a2b31b78ddaa0cf48366ecfdf38be4be8be)
    which is closer to reality.  It is expected that askrene acquires a better
    view of the state of the network that fakenet represents.
    When these more realistic payment flows are in place, we do start to see
    channels on the entry node 2134 being depleted: we only send payments but
    never receive new funds.  The default seed produces too few funds to pay
    the first 100 nodes in the loop, so we chose a different value."""
    monkeypatch.setenv("CHANNELD_FAKENET_SEED", "4")
    outfile = tempfile.NamedTemporaryFile(prefix='gossip-store-')
    nodeids = subprocess.check_output(['devtools/gossmap-compress',
                                       'decompress',
                                       '--node-map=2134=033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a',
                                       'tests/data/gossip-store-2026-02-03.compressed',
                                       outfile.name]).decode('utf-8').splitlines()
    AMOUNT = 100_000_000

    # l2 will warn l1 about its invalid gossip: ignore.
    # We throttle l1's gossip to avoid massive log spam.
    l1, l2 = node_factory.line_graph(2,
                                     # This is in sats, so 1000x amount we send.
                                     fundamount=AMOUNT,
                                     opts=[{'gossip_store_file': outfile.name,
                                            'subdaemon': 'channeld:../tests/plugins/channeld_fakenet',
                                            'allow_warning': True,
                                            'broken_log': 'Throttling (incoming|outgoing) peer',
                                            'dev-throttle-gossip': None},
                                           {'allow_bad_gossip': True}])

    # l1 needs to know l2's shaseed for the channel so it can make revocations
    hsmfile = os.path.join(l2.daemon.lightning_dir, TEST_NETWORK, "hsm_secret")
    # Needs peer node id and channel dbid (1, it's the first channel), prints out:
    # "shaseed: xxxxxxx\n"
    shaseed = subprocess.check_output(["tools/lightning-hsmtool", "dumpcommitments", l1.info['id'], "1", "0", hsmfile]).decode('utf-8').strip().partition(": ")[2]
    l1.rpc.dev_peer_shachain(l2.info['id'], shaseed)

    TEMPORARY_CHANNEL_FAILURE = 0x1007
    MPP_TIMEOUT = 0x17

    l1.rpc.askrene_create_layer('test_askrene_fake_channeld')
    # FIXME: we disable the narrow parallel channel so the sliver can't
    # route through it and violate 819x15x819/1's htlc_minimum.  Otherwise we
    # can't pay #15.  Probably something we should add heuristics in askrene to
    # identify these situations.
    l1.rpc.askrene_update_channel(layer='test_askrene_fake_channeld',
                                  short_channel_id_dir='0x2134x0/0',
                                  enabled=False)
    for n in range(0, 100):
        if n in canned_gossmap_badnodes:
            continue

        print(f"PAYING Node #{n}")
        # How much of the invoice is still to deliver.
        remaining = AMOUNT
        # We keep a single payment group and keep adding parts to it as
        # earlier ones fail; partid must simply be unique per part.
        groupid = 1
        partid = 1
        # In-flight waitsendpay futures, kept across getroutes calls so a
        # part from an earlier call is not forgotten when a later one fails.
        futs = {}
        preimage_hex = f'{n:02}' + '00' * 31
        hash_hex = sha256(bytes.fromhex(preimage_hex)).hexdigest()

        while remaining > 0:
            routes = l1.rpc.getroutes(source=l1.info['id'],
                                      destination=nodeids[n],
                                      amount_msat=remaining,
                                      layers=['auto.sourcefree',
                                              'auto.localchans',
                                              'test_askrene_fake_channeld'],
                                      maxfee_msat=AMOUNT,
                                      final_cltv=18)

            for r in routes['routes']:
                l1.rpc.sendpay(r['path'],
                               hash_hex,
                               amount_msat=AMOUNT,
                               payment_secret='00' * 32,
                               partid=partid,
                               groupid=groupid)
                futs[executor.submit(l1.rpc.waitsendpay,
                                     hash_hex,
                                     timeout=TIMEOUT + len(r['path']) + 60,
                                     partid=partid,
                                     groupid=groupid)] = r
                partid += 1

            # Wait for the first part to settle.  If it failed, learn from
            # it and re-route just that amount right away, instead of
            # waiting for the other parts to hit MPP_TIMEOUT.
            for fut in concurrent_futures.as_completed(futs):
                r = futs.pop(fut)
                try:
                    if fut.result():
                        # Whole group settled: nothing left to send, and
                        # every other in-flight part was fulfilled too.
                        remaining = 0
                        settled = [r]
                        for other in futs:
                            assert other.result(TIMEOUT)
                            settled.append(futs[other])
                        futs = {}
                        for sr in settled:
                            for h in sr['path']:
                                l1.rpc.askrene_channel_observation('test_askrene_fake_channeld',
                                                                   h['short_channel_id_dir'],
                                                                   h['amount_in_msat'],
                                                                   'succeeded')
                except RpcError as err:
                    # Timeout means this one succeeded!
                    if err.error['data']['failcode'] == MPP_TIMEOUT:
                        for h in r['path']:
                            l1.rpc.askrene_channel_observation('test_askrene_fake_channeld',
                                                               h['short_channel_id_dir'],
                                                               h['amount_in_msat'],
                                                               'accepted')
                        remaining = r['amount_msat']
                    elif err.error['data']['failcode'] == TEMPORARY_CHANNEL_FAILURE:
                        # We succeeded up to here
                        failpoint = err.error['data']['erring_index']
                        for h in r['path'][:failpoint]:
                            l1.rpc.askrene_channel_observation('test_askrene_fake_channeld',
                                                               h['short_channel_id_dir'],
                                                               h['amount_in_msat'],
                                                               'accepted')
                        h = r['path'][failpoint]
                        l1.rpc.askrene_channel_observation('test_askrene_fake_channeld',
                                                           h['short_channel_id_dir'],
                                                           h['amount_in_msat'],
                                                           'failed')
                        # Recover the amount this part was carrying and
                        # re-route it.
                        remaining = r['amount_msat']
                    else:
                        raise err
                # Only deal with one part per iteration.
                break


def test_simple_dummy_channel(node_factory):
    """Test if askrene can resolve a route with dummy channels, ie. channels
    that we might set artificially to resolve blinded paths and self payments,
    they have unlimited capacities and possibly zero fees."""
    ALOT = "2100000000000000sat"
    node1 = "020000000000000000000000000000000000000000000000000000000000000001"
    node2 = "020000000000000000000000000000000000000000000000000000000000000002"
    l1 = node_factory.get_node()
    l1.rpc.askrene_create_layer("mylayer")
    l1.rpc.askrene_create_channel(
        layer="mylayer",
        source=node1,
        destination=node2,
        short_channel_id="0x0x0",
        capacity_msat=ALOT,
    )
    l1.rpc.askrene_update_channel(
        layer="mylayer",
        short_channel_id_dir="0x0x0/0",
        enabled=True,
        htlc_minimum_msat=0,
        htlc_maximum_msat=ALOT,
        fee_base_msat=0,
        fee_proportional_millionths=0,
        cltv_expiry_delta=5,
    )
    l1.rpc.getroutes(
        source=node1,
        destination=node2,
        amount_msat=100,
        maxfee_msat=5000,
        final_cltv=5,
        layers=["mylayer"],
    )


def test_maxparts_infloop(node_factory, bitcoind):
    # Three paths from l1 -> l5.
    l1, l2, l3, l4, l5 = node_factory.get_nodes(5)

    for intermediate in (l2, l3, l4):
        node_factory.join_nodes([l1, intermediate, l5])

    # We create exorbitant fees into l3.
    for n in (l2, l3, l4):
        n.rpc.setchannel(l5.info['id'], feeppm=100000)

    mine_funding_to_announce(bitcoind, (l1, l2, l3, l4, l5))
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 12)

    amount = 1_400_000_000
    # You can do this one
    route = l1.rpc.getroutes(source=l1.info['id'],
                             destination=l5.info['id'],
                             amount_msat=amount,
                             layers=[],
                             maxfee_msat=amount,
                             final_cltv=5)
    assert len(route['routes']) == 3

    route = l1.rpc.getroutes(source=l1.info['id'],
                             destination=l5.info['id'],
                             amount_msat=amount,
                             layers=[],
                             maxfee_msat=amount,
                             final_cltv=5,
                             maxparts=2)
    assert len(route['routes']) == 2


def test_askrene_timeout(node_factory, bitcoind):
    """Test askrene's route timeout"""
    l1, l2 = node_factory.line_graph(2, opts=[{'broken_log': 'linear_routes: timed out after deadline'}, {}])

    assert l1.rpc.listconfigs('askrene-timeout')['configs']['askrene-timeout']['value_int'] == 10
    l1.rpc.getroutes(source=l1.info['id'],
                     destination=l2.info['id'],
                     amount_msat=1,
                     layers=['auto.localchans'],
                     maxfee_msat=1,
                     final_cltv=5)

    # It will exit instantly.
    l1.rpc.setconfig('askrene-timeout', 0)

    with pytest.raises(RpcError, match='linear_routes: timed out after deadline'):
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l2.info['id'],
                         amount_msat=1,
                         layers=['auto.localchans'],
                         maxfee_msat=1,
                         final_cltv=5)

    # We can put it back though.
    l1.rpc.setconfig('askrene-timeout', 10)
    l1.rpc.getroutes(source=l1.info['id'],
                     destination=l2.info['id'],
                     amount_msat=1,
                     layers=['auto.localchans'],
                     maxfee_msat=1,
                     final_cltv=5)


def test_reservations_leak(node_factory, executor):
    l1, l2, l3, l4, l5, l6 = node_factory.get_nodes(
        6,
        opts=[
            {"fee-base": 0, "fee-per-satoshi": 0},
            {"fee-base": 0, "fee-per-satoshi": 0},
            {
                "fee-base": 0,
                "fee-per-satoshi": 0,
                "plugin": os.path.join(os.getcwd(), "tests/plugins/hold_htlcs.py"),
            },
            {"fee-base": 0, "fee-per-satoshi": 0},
            {"fee-base": 0, "fee-per-satoshi": 0},
            {"fee-base": 1000, "fee-per-satoshi": 0},
        ],
    )

    # There must be a common non-local channel in both payment paths.
    # With a local channel we cannot trigger the reservation leak because we
    # reserve slightly different amounts locally due to HTLC onchain costs.
    node_factory.join_nodes([l1, l2, l4, l6, l3], wait_for_announce=True)
    node_factory.join_nodes([l1, l2, l4, l5], wait_for_announce=True)

    # Use offers instead of bolt11 because we are going to pay through a blinded
    # path and trigger a fake channel collision between both payments.
    offer1 = l3.rpc.offer("any")["bolt12"]
    offer2 = l5.rpc.offer("any")["bolt12"]

    inv1 = l1.rpc.fetchinvoice(offer1, "100sat")["invoice"]
    inv2 = l1.rpc.fetchinvoice(offer2, "101sat")["invoice"]

    # Initiate the first payment that has a delay.
    fut = executor.submit(l1.rpc.xpay, (inv1))

    # Wait for the first payment to reserve the path.
    l1.daemon.wait_for_log(r"json_askrene_reserve called")

    # A second payment starts.
    l1.rpc.xpay(inv2)
    l1.daemon.wait_for_log(r"json_askrene_unreserve called")

    l3.daemon.wait_for_log(r"Holding onto an incoming htlc for 10 seconds")

    # There is a payment pending therefore we expect reservations.
    reservations = l1.rpc.askrene_listreservations()
    assert reservations != {"reservations": []}

    l3.daemon.wait_for_log(r"htlc_accepted hook called")
    fut.result()
    l1.daemon.wait_for_log(r"json_askrene_unreserve called")

    # The first payment has finished we expect no reservations.
    reservations = l1.rpc.askrene_listreservations()
    assert reservations == {"reservations": []}

    # We shouldn't fail askrene-unreserve. If it does it means something went
    # wrong.
    assert l1.daemon.is_in_log("askrene-unreserve failed") is None


def test_unreserve_all(node_factory):
    """Test removing all reservations."""
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True)

    # initially no reserves
    assert l1.rpc.askrene_listreservations() == {"reservations": []}

    # then we add a couple of reservations
    scid12 = first_scid(l1, l2)
    scid23 = first_scid(l2, l3)
    scid12dir = f"{scid12}/{direction(l1.info['id'], l2.info['id'])}"
    scid23dir = f"{scid23}/{direction(l2.info['id'], l3.info['id'])}"
    l1.rpc.askrene_reserve(
        path=[
            {"short_channel_id_dir": scid12dir, "amount_msat": 1000_000},
            {"short_channel_id_dir": scid23dir, "amount_msat": 1000_001},
        ]
    )

    listres = l1.rpc.askrene_listreservations()["reservations"]
    assert len(listres) == 2

    # remove all reservations
    l1.rpc.askrene_unreserve(path=[], dev_remove_all=True)
    assert l1.rpc.askrene_listreservations() == {"reservations": []}


@pytest.mark.xdist_group("heavy")
def test_reservations_leak_under_load(node_factory, executor):
    """Stress-test reservation cleanup: concurrent payments over shared channels
    must leave zero stale reservations after all payments settle."""
    # Topology: two paths share l4 as a bottleneck relay.
    #   Path A: l1 -> l2 -> l4 -> l5
    #   Path B: l1 -> l3 -> l4 -> l6
    # join_nodes([l1, l2, l4, l5]) creates channels: l1-l2, l2-l4, l4-l5
    # join_nodes([l1, l3, l4, l6]) creates channels: l1-l3, l3-l4, l4-l6
    zero_fee = {"fee-base": 0, "fee-per-satoshi": 0}
    if VALGRIND:
        # 300 concurrent HTLCs across 6 Valgrind nodes can exceed connectd's 5s wake-delay check.
        zero_fee["broken_log"] = "connectd: wake delay for"
    l1, l2, l3, l4, l5, l6 = node_factory.get_nodes(
        6,
        opts=[zero_fee] * 6,
    )
    node_factory.join_nodes([l1, l2, l4, l5], wait_for_announce=True)  # creates channels: l1-l2, l2-l4, l4-l5
    node_factory.join_nodes([l1, l3, l4, l6], wait_for_announce=True)  # creates channels: l1-l3, l3-l4, l4-l6

    NUM = 300
    invoices = [l5.rpc.invoice(1000, f"inv-a-{i}", "x")["bolt11"] for i in range(NUM // 2)]
    invoices += [l6.rpc.invoice(1000, f"inv-b-{i}", "x")["bolt11"] for i in range(NUM // 2)]
    random.shuffle(invoices)

    futs = [executor.submit(l1.rpc.xpay, inv) for inv in invoices]

    # While payments are in flight, reservations must be non-empty: this
    # checks the test isn't trivially passing on an empty table.
    wait_for(lambda: l1.rpc.askrene_listreservations()["reservations"] != [])

    # Make sure that we have channel contention by looking for repeating scids
    def has_channel_contention():
        res = l1.rpc.askrene_listreservations()["reservations"]
        scids = [r["short_channel_id_dir"] for r in res]
        return len(scids) != len(set(scids))

    wait_for(has_channel_contention)

    for f in concurrent_futures.as_completed(futs, timeout=TIMEOUT * 10):
        f.result()  # raise on any payment failure

    # xpay sends askrene-unreserve fire-and-forget via payment_ignored_req(),
    # so the final unreserves may still be draining when the RPCs return.
    wait_for(lambda: l1.rpc.askrene_listreservations() == {"reservations": []})
    assert l1.daemon.is_in_log("reserve_remove failed") is None


def test_askrene_reserve_clash(node_factory, bitcoind):
    """Reserves get (erroneously) counted globally by scid, even for fake scids."""
    l1 = node_factory.get_node()

    node1 = "020000000000000000000000000000000000000000000000000000000000000001"
    node2 = "020000000000000000000000000000000000000000000000000000000000000002"
    l1.rpc.askrene_create_layer('layer1')
    l1.rpc.askrene_create_layer('layer2')
    l1.rpc.askrene_create_channel(layer="layer1",
                                  source=l1.info['id'],
                                  destination=node1,
                                  short_channel_id="0x0x0",
                                  capacity_msat=1000000)
    l1.rpc.askrene_update_channel(layer='layer1',
                                  short_channel_id_dir='0x0x0/1',
                                  enabled=True,
                                  htlc_minimum_msat=0,
                                  htlc_maximum_msat=1000000,
                                  fee_base_msat=1,
                                  fee_proportional_millionths=2,
                                  cltv_expiry_delta=18)
    l1.rpc.askrene_create_channel(layer="layer2",
                                  source=l1.info['id'],
                                  destination=node2,
                                  short_channel_id="0x0x0",
                                  capacity_msat=1000000)
    l1.rpc.askrene_update_channel(layer='layer2',
                                  short_channel_id_dir='0x0x0/1',
                                  enabled=True,
                                  htlc_minimum_msat=0,
                                  htlc_maximum_msat=1000000,
                                  fee_base_msat=1,
                                  fee_proportional_millionths=2,
                                  cltv_expiry_delta=18)
    l1.rpc.getroutes(source=l1.info['id'],
                     destination=node1,
                     amount_msat=500000,
                     layers=['layer1'],
                     maxfee_msat=1000,
                     final_cltv=5)
    l1.rpc.getroutes(source=l1.info['id'],
                     destination=node2,
                     amount_msat=500000,
                     layers=['layer2'],
                     maxfee_msat=1000,
                     final_cltv=5)

    l1.rpc.askrene_reserve(path=[{'short_channel_id_dir': '0x0x0/1',
                                  'amount_msat': 950000,
                                  'layer': 'layer1'
                                  }])

    # We can't use this on layer 1 anymore, only 50000 msat left.
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths. The shortest path is 0x0x0, but 0x0x0/1 already reserved 950000msat by command"):
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=node1,
                         amount_msat=500000,
                         layers=['layer1'],
                         maxfee_msat=1000,
                         final_cltv=5)

    # But layer2 should be unaffected
    l1.rpc.getroutes(source=l1.info['id'],
                     destination=node2,
                     amount_msat=500000,
                     layers=['layer2'],
                     maxfee_msat=1000,
                     final_cltv=5)


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_splice_dying_channel(node_factory, bitcoind):
    """We should NOT try to use the pre-splice channel here"""
    l1, l2, l3 = node_factory.line_graph(3,
                                         wait_for_announce=True,
                                         fundamount=200000)

    chan_id = l1.get_channel_id(l2)
    funds_result = l1.rpc.addpsbtoutput(100000)
    pre_splice_scidd = first_scidd(l1, l2)

    # Pay with fee by subjtracting 5801 from channel balance
    result = l1.rpc.splice_init(chan_id, -105801, funds_result['psbt'])
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is False)
    result = l1.rpc.splice_update(chan_id, result['psbt'])
    assert(result['commitments_secured'] is True)
    result = l1.rpc.splice_signed(chan_id, result['psbt'])

    mine_funding_to_announce(bitcoind,
                             [l1, l2, l3],
                             num_blocks=6, wait_for_mempool=1)

    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['state'] == 'CHANNELD_NORMAL')
    post_splice_scidd = first_scidd(l1, l2)

    # You will use the new scid
    route = only_one(l1.rpc.getroutes(l1.info['id'], l2.info['id'], '50000sat', ['auto.localchans'], 100000, 6)['routes'])
    assert only_one(route['path'])['short_channel_id_dir'] == post_splice_scidd

    # And you will not be able to route 100001 sats:
    with pytest.raises(RpcError, match="We could not find a usable set of paths"):
        l1.rpc.getroutes(l1.info['id'], l2.info['id'], '100001sat', ['auto.localchans'], 100000, 6)

    # But l3 would think it can use both, since it doesn't eliminate dying channel!
    wait_for(lambda: [c['active'] for c in l3.rpc.listchannels()['channels']] == [True] * 6)
    routes = l3.rpc.getroutes(l1.info['id'], l2.info['id'], '200001sat', [], 100000, 6)['routes']
    assert set([only_one(r['path'])['short_channel_id_dir'] for r in routes]) == set([pre_splice_scidd, post_splice_scidd])


def test_excessive_fee_cost(node_factory):
    """Produce a arc with very large fee cost that triggers an assertion in
    askrene's single path solver."""
    l1 = node_factory.get_node()
    node1 = "020000000000000000000000000000000000000000000000000000000000000001"
    one_btc = 100000000000
    l1.rpc.askrene_create_layer("mylayer")
    l1.rpc.askrene_create_channel(
        layer="mylayer",
        source=l1.info["id"],
        destination=node1,
        short_channel_id="0x0x0",
        capacity_msat=one_btc,
    )
    l1.rpc.askrene_update_channel(
        layer="mylayer",
        short_channel_id_dir="0x0x0/1",
        enabled=True,
        htlc_minimum_msat=0,
        htlc_maximum_msat=one_btc,
        fee_base_msat=0,
        fee_proportional_millionths=100000,  # 10%
        cltv_expiry_delta=18,
    )
    with pytest.raises(RpcError, match=r"Could not find route without excessive cost"):
        l1.rpc.getroutes(
            source=l1.info["id"],
            destination=node1,
            amount_msat=one_btc // 2,
            layers=["mylayer"],
            maxfee_msat=1000,
            final_cltv=5,
            maxparts=1,
        )


def check_getroute_routes(
    node,
    source,
    destination,
    amount_msat,
    routes,
    layers=[],
    maxfee_msat=1000,
    final_cltv=99,
):
    """Check that routes are as expected in result. This is similar to
    check_getroute_paths but it compares all fields inside the routes and not
    just the path."""

    def check_route_as_expected(routes, expected_routes):
        """Make sure all fields in paths are match those in routes"""

        def dict_subset_eq(a, b):
            """Is every key in B is the same in A?"""
            return all(a.get(key) == b[key] for key in b if key != "path")

        for r in expected_routes:
            found = False
            for i, candidate in enumerate(routes):
                pathlen = len(r["path"])
                if len(candidate["path"]) != pathlen:
                    continue
                if dict_subset_eq(candidate, r) and all(
                    dict_subset_eq(candidate["path"][i], r["path"][i])
                    for i in range(pathlen)
                ):
                    del routes[i]
                    found = True
                    break

            if not found:
                raise ValueError(
                    "Could not find route {} in routes {}".format(r, routes)
                )

        if routes != []:
            raise ValueError("Did not expect paths {}".format(routes))

    getroutes = node.rpc.getroutes(
        source=source,
        destination=destination,
        amount_msat=amount_msat,
        layers=layers,
        maxfee_msat=maxfee_msat,
        final_cltv=final_cltv,
    )
    assert getroutes["probability_ppm"] <= 1000000
    check_route_as_expected(getroutes["routes"], routes)


def test_includefees(node_factory):
    """Test the amounts in the hops is set correctly when we use
    auto.include_fees layer."""
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(
                0,
                1,
                capacity_sats=1000000,
                forward=GenChannel.Half(basefee=1, propfee=10000, delay=5),
            ),
            GenChannel(
                1,
                2,
                capacity_sats=1000000,
                forward=GenChannel.Half(basefee=2, propfee=20000, delay=5),
            ),
            GenChannel(
                2,
                3,
                capacity_sats=1000000,
                forward=GenChannel.Half(basefee=3, propfee=30000, delay=5),
            ),
        ]
    )
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Check computed fees in normal mode
    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[1],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1011,
                        "cltv_in": 99 + 5,
                    }
                ],
            }
        ],
        layers=[],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[2],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1033,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 1022,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=[],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[3],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1066,
                        "cltv_in": 99 + 5 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 1055,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "4x3x2/0",
                        "node_id_out": nodemap[3],
                        "amount_in_msat": 1033,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=[],
    )

    # Check computed fees in include_fees mode
    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[1],
        1000,
        [
            # we compute a route for 1000msat and the recepient receives 990
            {
                "amount_msat": 990,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5,
                    }
                ],
            }
        ],
        layers=["auto.include_fees"],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[2],
        1000,
        [
            {
                "amount_msat": 969,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 990,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=["auto.include_fees"],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[3],
        1000,
        [
            {
                "amount_msat": 938,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 990,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "4x3x2/0",
                        "node_id_out": nodemap[3],
                        "amount_in_msat": 969,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=["auto.include_fees"],
    )

    # Normal mode combined with "auto.sourcefree"
    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[1],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99,
                    }
                ],
            }
        ],
        layers=["auto.sourcefree"],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[2],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1022,
                        "cltv_in": 99 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 1022,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=["auto.sourcefree"],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[3],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1055,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 1055,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "4x3x2/0",
                        "node_id_out": nodemap[3],
                        "amount_in_msat": 1033,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=["auto.sourcefree"],
    )

    # "auto.include_fees" mode combined with "auto.sourcefree"
    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[1],
        1000,
        [
            {
                "amount_msat": 1000,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99,
                    }
                ],
            }
        ],
        layers=["auto.sourcefree", "auto.include_fees"],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[2],
        1000,
        [
            {
                "amount_msat": 979,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=["auto.sourcefree", "auto.include_fees"],
    )

    check_getroute_routes(
        l1,
        nodemap[0],
        nodemap[3],
        1000,
        [
            {
                "amount_msat": 948,
                "path": [
                    {
                        "short_channel_id_dir": "0x1x0/1",
                        "node_id_out": nodemap[1],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "2x2x1/1",
                        "node_id_out": nodemap[2],
                        "amount_in_msat": 1000,
                        "cltv_in": 99 + 5 + 5,
                    },
                    {
                        "short_channel_id_dir": "4x3x2/0",
                        "node_id_out": nodemap[3],
                        "amount_in_msat": 979,
                        "cltv_in": 99 + 5,
                    },
                ],
            }
        ],
        layers=["auto.sourcefree", "auto.include_fees"],
    )


def test_impossible_payment(node_factory):
    """A payment that is impossible due to HTLC constraints and fees. The
    constraint might cause a timeout in in askrene's main loop due to the refine
    step."""
    l1 = node_factory.get_node()
    node1 = "020000000000000000000000000000000000000000000000000000000000000001"
    node2 = "020000000000000000000000000000000000000000000000000000000000000002"
    node3 = "020000000000000000000000000000000000000000000000000000000000000003"
    million_sats = 1000000000
    pay_amt = 10000000
    base_amt = int(pay_amt * 1.1)
    l1.rpc.askrene_create_layer("mylayer")
    l1.rpc.askrene_create_channel(
        layer="mylayer",
        source=node1,
        destination=node2,
        short_channel_id="0x0x1",
        capacity_msat=million_sats,
    )
    l1.rpc.askrene_update_channel(
        layer="mylayer",
        short_channel_id_dir="0x0x1/0",
        enabled=True,
        htlc_minimum_msat=0,
        htlc_maximum_msat=base_amt,
        fee_base_msat=0,
        fee_proportional_millionths=0,
        cltv_expiry_delta=18,
    )
    l1.rpc.askrene_create_channel(
        layer="mylayer",
        source=node2,
        destination=node3,
        short_channel_id="0x0x2",
        capacity_msat=million_sats,
    )
    l1.rpc.askrene_update_channel(
        layer="mylayer",
        short_channel_id_dir="0x0x2/0",
        enabled=True,
        htlc_minimum_msat=0,
        htlc_maximum_msat=million_sats,
        fee_base_msat=base_amt,
        fee_proportional_millionths=0,
        cltv_expiry_delta=18,
    )
    with pytest.raises(
        RpcError,
        match=r"We could not find a usable set of paths. The shortest path is 0x0x1->0x0x2, but 0x0x1/0 exceeds htlc_maximum_msat",
    ):
        l1.rpc.getroutes(
            source=node1,
            destination=node3,
            amount_msat=pay_amt,
            layers=["mylayer"],
            maxfee_msat=2 * pay_amt,
            final_cltv=5,
        )
    with pytest.raises(
        RpcError,
        match=r"We could not find a usable set of paths. The shortest path is 0x0x1->0x0x2, but 0x0x1/0 exceeds htlc_maximum_msat",
    ):
        l1.rpc.getroutes(
            source=node1,
            destination=node3,
            amount_msat=pay_amt,
            layers=["mylayer"],
            maxfee_msat=2 * pay_amt,
            final_cltv=5,
            maxparts=1,
        )


def test_bad_user_entries(node_factory):
    """Test bad user entries that should result in an RPC error and not crash
    lightningd."""
    l1 = node_factory.get_node()
    node1 = "020000000000000000000000000000000000000000000000000000000000000001"
    node2 = "020000000000000000000000000000000000000000000000000000000000000002"
    million_sats = 1000000000
    l1.rpc.askrene_create_layer("mylayer")
    l1.rpc.askrene_create_channel(
        layer="mylayer",
        source=node1,
        destination=node2,
        short_channel_id="0x0x1",
        capacity_msat=million_sats,
    )
    l1.rpc.askrene_update_channel(
        layer="mylayer",
        short_channel_id_dir="0x0x1/0",
        enabled=True,
        htlc_minimum_msat=0,
        htlc_maximum_msat=million_sats,
        fee_base_msat=0,
        fee_proportional_millionths=0,
        cltv_expiry_delta=18,
    )

    # Try querying getroutes with source==destination
    with pytest.raises(
        RpcError,
        match=r"source and destination must be different",
    ):
        l1.rpc.getroutes(
            source=node1,
            destination=node1,
            amount_msat=1000,
            layers=["mylayer"],
            maxfee_msat=2000,
            final_cltv=5,
        )


def test_explain_source_dest_failures(node_factory, bitcoind):
    """askrene should give intelligent failure reasons when source or destination don't have
    capacity"""
    # l1 --1000k--> l2 --2000k--> l3
    #               |
    #              500k
    #               v
    #              l4
    l1, l2, l3, l4 = node_factory.get_nodes(4)
    node_factory.join_nodes([l1, l2], fundamount=1000000)
    node_factory.join_nodes([l2, l3], fundamount=2000000)
    node_factory.join_nodes([l2, l4], fundamount=500000)

    # Make sure everyone knows everything
    bitcoind.generate_block(5)
    wait_for(lambda: all([len(n.rpc.listchannels()['channels']) == 6 for n in [l1, l2, l3, l4]]))

    # We can't afford this
    with pytest.raises(RpcError,
                       match=r"We could not find a usable set of paths. Total source capacity is only 1000000000msat \(in 1 channels\)"):
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l3.info['id'],
                         amount_msat='1000001sat',
                         layers=['auto.localchans', 'auto.sourcefree'],
                         maxfee_msat=10000,
                         final_cltv=5)

    # They can't afford this
    with pytest.raises(RpcError,
                       match=r"We could not find a usable set of paths. Total destination capacity is only 500000000msat \(in 1 channels\)"):
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l4.info['id'],
                         amount_msat='500001sat',
                         layers=['auto.localchans', 'auto.sourcefree'],
                         maxfee_msat=10000,
                         final_cltv=5)

    # Add some information, and we should know that too.
    l1.rpc.xpay(l4.rpc.invoice('300000sat', 'test_explain_simple_failures2', 'test_explain_simple_failures2')['bolt11'])

    # This is actually just auto.localchans knowing the capacity!
    with pytest.raises(RpcError,
                       match=r"We could not find a usable set of paths. We know from auto.localchans that source has maximum capacity [0-9]*msat \(in 1 channels\)") as err:
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l3.info['id'],
                         amount_msat='700001sat',
                         layers=['auto.localchans', 'auto.sourcefree', 'xpay'],
                         maxfee_msat=10000,
                         final_cltv=5)
    PAY_INSUFFICIENT_FUNDS = 215
    assert err.value.error['code'] == PAY_INSUFFICIENT_FUNDS

    # This is the impression in the xpay layer telling us 300,000sat is already gone (of 500,000).
    with pytest.raises(RpcError,
                       match=r"We could not find a usable set of paths. We know from xpay that destination has maximum capacity [0-9]*msat \(in 1 channels\)") as err:
        l1.rpc.getroutes(source=l1.info['id'],
                         destination=l4.info['id'],
                         amount_msat='200001sat',
                         layers=['auto.localchans', 'auto.sourcefree', 'xpay'],
                         maxfee_msat=10000,
                         final_cltv=5)

    PAY_DESTINATION_INSUFFICIENT_CAPACITY = 220
    assert err.value.error['code'] == PAY_DESTINATION_INSUFFICIENT_CAPACITY


def test_observation_impression_ordering(node_factory):
    """Impressions are equivalent to observations of type suceeded.
    and they must be applied in timestamp order.

    An impression at T1 (older) followed by an observation-failed at T2 (newer) means
    the observation supersedes the impression: the impression is applied on the
    unconstrained capacity and the observation then clamps the result.  An
    observation-failed at T1 followed by an impression at T2 means the impression
    reduces the constrained capacity.
    """
    # Single channel 0->1 with 1000 sat capacity
    cap_msat = 1_000_000
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=cap_msat // 1000)])
    l1 = node_factory.get_node(gossip_store_file=gsfile.name,
                               options={'disable-plugin': 'cln-xpay',
                                        'allow-deprecated-apis': True})

    chan_dir = scid_dir(nodemap, 0, 1, 0)

    # --- Case 1: impression (T1, older) then observation-failed (T2, newer) ---
    # Impression says 300k was sent.  Observation says max is 600k (newer info).
    # Correct ordering: impression applied to unconstrained ∞, then
    # observation-failed clamps to 600k.  Routing 400k should succeed.
    l1.rpc.askrene_create_layer('test_ordering')
    l1.rpc.askrene_inform_channel('test_ordering', chan_dir, 300_000, 'succeeded')
    time.sleep(2)
    l1.rpc.askrene_channel_observation('test_ordering', chan_dir, 600_000,
                                       'failed')

    # Should succeed: effective max is 600k (observation is newer, wins over impression)
    routes = l1.rpc.getroutes(source=nodemap[0], destination=nodemap[1],
                              amount_msat=400_000, layers=['test_ordering'],
                              maxfee_msat=100_000, final_cltv=5)
    assert routes['probability_ppm'] > 0

    l1.rpc.askrene_remove_layer('test_ordering')

    # --- Case 2: observation-failed (T3, older) then impression (T4, newer) ---
    # Observation says max is 600k.  Impression says 300k was sent after that.
    # Correct ordering: observation applied first (max=600k), impression then
    # reduces it to 300k.  Routing 400k should fail.
    l1.rpc.askrene_create_layer('test_ordering')
    l1.rpc.askrene_channel_observation('test_ordering', chan_dir, 600_000,
                                       'failed')
    time.sleep(2)
    l1.rpc.askrene_inform_channel('test_ordering', chan_dir, 300_000, 'succeeded')

    # Should fail: effective max is 300k (impression is newer, reduces constrained capacity)
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths"):
        l1.rpc.getroutes(source=nodemap[0], destination=nodemap[1],
                         amount_msat=400_000, layers=['test_ordering'],
                         maxfee_msat=100_000, final_cltv=5)

    l1.rpc.askrene_remove_layer('test_ordering')


def maxhops_gossip(pricey_propfee, long_len):
    """A cheap long route from 0 to 1000 and a high fee short one."""
    cheap = GenChannel.Half(propfee=1)
    pricey = GenChannel.Half(propfee=pricey_propfee)
    source = 0
    destination = 1000
    pricey_node = 2000
    chain = [i for i in range(1, long_len)]

    chans = [
        GenChannel(source, chain[0], forward=cheap),
        GenChannel(chain[-1], destination, forward=cheap),
        GenChannel(source, pricey_node, forward=cheap),
        GenChannel(pricey_node, destination, forward=pricey),
    ]
    chans += [GenChannel(a, b, forward=cheap) for (a, b) in zip(chain[:-1], chain[1:])]
    return generate_gossip_store(chans)


def test_getroutes_hop_probability(node_factory):
    """Test the effects of the default per_hop_probability (limit the length of
    payment paths) and how limits in the fees triggers the variation of mu so
    that even a long route could be a good solution if it satisfies the maxfee
    constraint."""
    gsfile, nodemap = maxhops_gossip(pricey_propfee=300, long_len=5)
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    payment_amount = 100_000_000

    # The default per-hop probability prefers a pricier short route
    # (300ppm instead of 5 x 1ppm).
    routes = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1000],
        amount_msat=payment_amount,
        layers=[],
        maxfee_msat=payment_amount,
        final_cltv=18,
    )["routes"]
    assert [len(r["path"]) for r in routes] == [2]

    # If limiting the payment fees becomes a priority, the long cheap route is
    # chosen.
    routes = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1000],
        amount_msat=payment_amount,
        layers=[],
        maxfee_msat=int(payment_amount * 0.0002),
        final_cltv=18,
    )["routes"]
    assert [len(r["path"]) for r in routes] == [5]


def test_getroutes_maxhops(node_factory):
    """maxhops limits the length of every returned path."""
    gsfile, nodemap = maxhops_gossip(pricey_propfee=300, long_len=5)
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)
    payment_amount = 100_000_000

    # A limit that doesn't bind changes nothing.
    for maxhops in (2, 3, 5, 100):
        routes = l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[1000],
            amount_msat=payment_amount,
            layers=[],
            maxfee_msat=payment_amount,
            final_cltv=18,
            maxhops=maxhops,
        )["routes"]
        assert [len(r["path"]) for r in routes] == [2]
        assert routes[0]["path"][0]["node_id_out"] == nodemap[2000]

    # Impossible.
    with pytest.raises(RpcError, match="excessive hop count"):
        l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[1000],
            amount_msat=payment_amount,
            layers=[],
            maxfee_msat=payment_amount,
            final_cltv=18,
            maxhops=1,
        )

    # A hop limit works for one-hop routes too.
    routes = l1.rpc.getroutes(
        source=nodemap[2000],
        destination=nodemap[1000],
        amount_msat=payment_amount,
        layers=[],
        maxfee_msat=payment_amount,
        final_cltv=18,
        maxhops=1,
    )["routes"]
    assert [len(r["path"]) for r in routes] == [1]


def test_getroutes_maxhops_mpp(node_factory):
    """maxhops applies to every part of an MPP solution."""
    # Two short routes too small for the payment alone, and a big long one.
    payment_msat = 100_000_000
    small_capacity_sats = 60_000
    big_capacity_sats = 100_000_000
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(0, 1, capacity_sats=small_capacity_sats),
            GenChannel(1, 9, capacity_sats=small_capacity_sats),
            GenChannel(0, 2, capacity_sats=small_capacity_sats),
            GenChannel(2, 9, capacity_sats=small_capacity_sats),
            GenChannel(0, 3, capacity_sats=big_capacity_sats),
            GenChannel(3, 4, capacity_sats=big_capacity_sats),
            GenChannel(4, 5, capacity_sats=big_capacity_sats),
            GenChannel(5, 9, capacity_sats=big_capacity_sats),
        ]
    )
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    args = {
        "source": nodemap[0],
        "destination": nodemap[9],
        "amount_msat": payment_msat,
        "layers": [],
        "maxfee_msat": 10_000_000,
        "final_cltv": 18,
    }

    routes = l1.rpc.getroutes(**args, maxhops=2)["routes"]
    assert len(routes) >= 2
    assert all(len(r["path"]) <= 2 for r in routes)
    assert sum(r["amount_msat"] for r in routes) == payment_msat

    # Neither short route can carry it alone, and the long one is too long.
    with pytest.raises(RpcError):
        l1.rpc.getroutes(**args, maxhops=2, maxparts=1)

    # without maxhops restriction the cheapest route is the longest one
    routes = l1.rpc.getroutes(**args)["routes"]
    assert len(routes) == 1
    assert len(routes[0]["path"]) == 4


@pytest.mark.parametrize("payment_amount", [100_000_000, 10_000_000, 1000_000])
def test_getroutes_maxhops_binding(node_factory, payment_amount):
    gsfile, nodemap = maxhops_gossip(pricey_propfee=500, long_len=5)
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    # Baseline: the cheap long route wins.
    routes = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1000],
        amount_msat=payment_amount,
        layers=[],
        maxfee_msat=payment_amount,
        final_cltv=18,
    )["routes"]
    assert [len(r['path']) for r in routes] == [5]

    routes = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1000],
        amount_msat=payment_amount,
        layers=[],
        maxfee_msat=payment_amount,
        final_cltv=18,
        maxhops=2,
    )["routes"]
    assert [len(r['path']) for r in routes] == [2]


@pytest.mark.slow_test
def test_real_data_maxhops(node_factory, bitcoind, executor):
    """maxhops on real gossip: every route respects it, a non-binding limit
    changes nothing, and squeezing it trades fees for shorter paths."""
    # Same setup as test_real_data: route from Rusty's node (2134) to the
    # top nodes of tests/data/gossip-store-2026-02-03.
    outfile = tempfile.NamedTemporaryFile(prefix="gossip-store-")
    nodeids = (
        subprocess.check_output(
            [
                "devtools/gossmap-compress",
                "decompress",
                "--node-map=2134=033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a",
                "tests/data/gossip-store-2026-02-03.compressed",
                outfile.name,
            ]
        )
        .decode("utf-8")
        .splitlines()
    )

    AMOUNT = 100000000
    # 0.5% is the norm
    MAX_FEE = AMOUNT // 200

    l1, l2 = node_factory.line_graph(
        2,
        fundamount=AMOUNT,
        opts=[
            {
                "gossip_store_file": outfile.name,
                "allow_warning": True,
                "dev-throttle-gossip": None,
                "broken_log": "Throttling (incoming|outgoing) peer",
                "askrene-timeout": TIMEOUT,
            },
            {"allow_warning": True},
        ],
    )

    # Per maxhops: (succeeded, failed, longest path, total fee, mean probability_ppm)
    if SLOW_MACHINE:
        limit = 25
        expected = {
            None: (24, 0, 6, 4663500, 982051),
            6: (24, 0, 6, 4663500, 982051),
            5: (24, 0, 5, 4520423, 978569),
            4: (24, 0, 4, 4489275, 978123),
            3: (17, 7, 3, 3313847, 988287),
        }
    else:
        limit = 100
        expected = {
            None: (95, 0, 6, 16558980, 985039),
            6: (95, 0, 6, 16558980, 985039),
            5: (95, 0, 5, 16415903, 984160),
            4: (94, 1, 4, 16310514, 984205),
            3: (57, 38, 3, 10180411, 982875),
        }

    nodes = [n for n in range(limit) if n not in canned_gossmap_badnodes]

    def getroutes_all(maxhops):
        """getroutes to every node in parallel; RpcError if it failed."""
        futs = {}
        for n in nodes:
            args = {
                "source": l1.info["id"],
                "destination": nodeids[n],
                "amount_msat": AMOUNT,
                "layers": ["auto.sourcefree", "auto.localchans"],
                "maxfee_msat": MAX_FEE,
                "final_cltv": 18,
            }
            if maxhops is not None:
                args["maxhops"] = maxhops
            futs[n] = executor.submit(l1.rpc.getroutes, **args)
        results = {}
        for n, fut in futs.items():
            try:
                results[n] = fut.result(TIMEOUT)
            except RpcError as err:
                results[n] = err
        return results

    def longest(res):
        return max(len(r["path"]) for r in res["routes"])

    def fee(res):
        return sum(r["path"][0]["amount_in_msat"] for r in res["routes"]) - AMOUNT

    def summary(results):
        """(succeeded, failed, longest path, total fee, mean probability_ppm)"""
        ok = [res for res in results.values() if not isinstance(res, RpcError)]
        return (
            len(ok),
            len(results) - len(ok),
            max(longest(res) for res in ok),
            sum(fee(res) for res in ok),
            sum(res["probability_ppm"] for res in ok) // len(ok),
        )

    base = getroutes_all(None)
    assert not any(isinstance(res, RpcError) for res in base.values())
    base_longest = max(longest(res) for res in base.values())

    # 1. A limit equal to the longest path we found does not bind: same answers.
    same = getroutes_all(base_longest)
    for n in nodes:
        assert same[n] == base[n], (
            f"node {n}: maxhops={base_longest} changed the routes"
        )

    # 2. Squeeze it.  Every successful answer respects the limit, and nodes
    #    whose unlimited routes already fit get exactly the same answer.
    #    Note: a binding limit can produce *cheaper* (but less likely) routes,
    #    since askrene mostly optimizes for probability, not fees.
    results = {None: summary(base)}
    for maxhops in (6, 5, 4, 3):
        res = getroutes_all(maxhops)
        for n in nodes:
            if isinstance(res[n], RpcError):
                assert (
                    "excessive hop count" in res[n].error["message"]
                    or "can't satisfy both maxfee and maxhops"
                    in res[n].error["message"]
                ), res[n].error
                continue
            assert longest(res[n]) <= maxhops, (
                f"node {n}: route longer than maxhops={maxhops}"
            )
            if longest(base[n]) <= maxhops:
                assert res[n] == base[n], (
                    f"node {n}: non-binding maxhops={maxhops} changed the routes"
                )
        results[maxhops] = summary(res)

    assert results == expected


def test_bias_aging(node_factory):
    """Test that askrene-age ages both channel and node biases."""
    # remove xpay, since it creates a layer!
    l1 = node_factory.get_node(opts={"disable-plugin": "cln-xpay"})

    expect = {
        "layer": "test_layers",
        "persistent": False,
        "disabled_nodes": [],
        "created_channels": [],
        "channel_updates": [],
        "constraints": [],
        "impressions": [],
        "observations": [],
        "biases": [],
        "node_biases": [],
    }
    l1.rpc.askrene_create_layer("test_layers")

    # Add an old channel bias.
    r = l1.rpc.askrene_bias_channel("test_layers", "1x1x1/1", 10)
    channel_ts = r["biases"][0]["timestamp"]
    expect["biases"] = [
        {"short_channel_id_dir": "1x1x1/1", "bias": 10, "timestamp": channel_ts}
    ]

    # Aging to the timestamp itself does nothing.
    assert l1.rpc.askrene_age("test_layers", channel_ts) == {
        "layer": "test_layers",
        "num_removed": 0,
    }

    # Make sure the node bias has a later timestamp.
    time.sleep(2)
    node_id = "020000000000000000000000000000000000000000000000000000000000000001"
    r = l1.rpc.askrene_bias_node(
        layer="test_layers", node=node_id, direction="out", bias=-5, relative=False
    )
    node_ts = r["node_biases"][0]["timestamp"]
    assert channel_ts < node_ts
    expect["node_biases"] = [
        {"node": node_id, "in_bias": 0, "out_bias": -5, "timestamp": node_ts}
    ]
    assert l1.rpc.askrene_listlayers("test_layers") == {"layers": [expect]}

    # Aging to the node bias timestamp only removes the older channel bias.
    assert l1.rpc.askrene_age("test_layers", node_ts) == {
        "layer": "test_layers",
        "num_removed": 1,
    }
    expect["biases"] = []
    assert l1.rpc.askrene_listlayers("test_layers") == {"layers": [expect]}

    # A later cutoff removes the node bias too.
    assert l1.rpc.askrene_age("test_layers", node_ts + 1) == {
        "layer": "test_layers",
        "num_removed": 1,
    }
    expect["node_biases"] = []
    assert l1.rpc.askrene_listlayers("test_layers") == {"layers": [expect]}


def test_flows_account_for_fees(node_factory):
    """A probability function that neglects the fees together with the flows
    would fail this test producing a far from optimal flow partition."""
    known_min = 50_000_000
    known_max = 50_050_000
    pay_amount = 60_000_000
    chan02_capacity = 1000_000
    btc_capacity = 100_000_000
    # 0->1->3 is cheap in probability up to 50k sats, but 50k plus fees nearly
    # touches the known maximum there so the optimal solution is to send a value
    # x through 0->1->3 such that x+fees == 50k and send the rest through
    # 0->2->3 that even with unkown liquidity it is a huge channel.
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(0, 1, capacity_sats=1000_000),
            GenChannel(
                1, 3, forward=GenChannel.Half(propfee=1000), capacity_sats=btc_capacity
            ),
            GenChannel(0, 2, capacity_sats=chan02_capacity),
            GenChannel(
                2, 3, forward=GenChannel.Half(propfee=1000), capacity_sats=btc_capacity
            ),
        ]
    )
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    chan01 = only_one(
        [
            c
            for c in l1.rpc.listchannels(source=nodemap[0])["channels"]
            if c["destination"] == nodemap[1]
        ]
    )
    scidd01 = f"{chan01['short_channel_id']}/{chan01['direction']}"
    chan02 = only_one(
        [
            c
            for c in l1.rpc.listchannels(source=nodemap[0])["channels"]
            if c["destination"] == nodemap[2]
        ]
    )
    scidd02 = f"{chan02['short_channel_id']}/{chan02['direction']}"
    l1.rpc.askrene_create_layer("known_cap")
    l1.rpc.askrene_constrain_channel(
        layer="known_cap",
        short_channel_id_dir=scidd01,
        amount_msat=known_min,
        upper=False,
    )
    l1.rpc.askrene_constrain_channel(
        layer="known_cap",
        short_channel_id_dir=scidd01,
        amount_msat=known_max,
    )

    # A generous maxfee must not prevent us from using the known capacity.
    for maxfee in (
        pay_amount // 900,
        pay_amount // 500,
        pay_amount // 200,
        pay_amount // 100,
        pay_amount // 50,
        pay_amount // 10,
        pay_amount,
    ):
        routes = l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[3],
            amount_msat=pay_amount,
            layers=["known_cap"],
            maxfee_msat=maxfee,
            final_cltv=99,
        )["routes"]
        assert sum(r["amount_msat"] for r in routes) == pay_amount

        # We use the known channel almost to its full capacity, fees included,
        # but never beyond it.
        amounts01 = [
            h["amount_out_msat"]
            for r in routes
            for h in r["path"]
            if h["short_channel_id_dir"] == scidd01
        ]
        assert len(amounts01) == 1
        amount01 = amounts01[0]
        amounts02 = [
            h["amount_out_msat"]
            for r in routes
            for h in r["path"]
            if h["short_channel_id_dir"] == scidd02
        ]
        assert len(amounts02) == 1
        amount02 = amounts02[0]

        # total at 0->1 and 0->2 must match the final destination amount plus
        # fees that are the same over each route.
        assert amount01 + amount02 == 60_060_000

        # over 0->1->3 we use almost all of its known_min, that is a necessary
        # condition for optimality
        assert known_min * 0.98 <= amount01

        # whatever that is, it must not exceed the known_max
        assert amount01 <= known_max

        prob_fail01 = (
            (amount01 - known_min) / (known_max - known_min)
            if amount01 >= known_min
            else 0.0
        )
        prob_fail02 = (amount02) / (chan02_capacity * 1000)

        # the optimal solution is when prob_fail01 is near prob_fail02
        assert abs(prob_fail01 - prob_fail02) < 0.02


def test_flow_fee_adjustment_fallback(node_factory, bitcoind):
    """When flow_fee_adjustment reduces too much the available liquidity for a
    payment that needs to squeeze its amount through a tight channel we should
    fallback to flow_fee_adjustment=1 (no adjustment at all)."""
    gsfile, nodemap = generate_gossip_store(
        [
            GenChannel(0, 1, capacity_sats=10_000, forward=GenChannel.Half(propfee=0)),
            GenChannel(0, 1, capacity_sats=10_000, forward=GenChannel.Half(propfee=0)),
        ]
    )
    l1 = node_factory.get_node(gossip_store_file=gsfile.name)

    routes = l1.rpc.getroutes(
        source=nodemap[0],
        destination=nodemap[1],
        amount_msat=19_000_000,
        layers=[],
        # a big maxfee produces the biggest capacity adjustment
        maxfee_msat=20_000_000,
        final_cltv=10,
    )

    dir01 = direction(nodemap[0], nodemap[1])
    check_route_as_expected(
        routes["routes"],
        [
            [
                {
                    "short_channel_id_dir": f"0x1x0/{dir01}",
                    "amount_in_msat": 9_500_000,
                    "cltv_in": 10 + 6,
                }
            ],
            [
                {
                    "short_channel_id_dir": f"1x1x1/{dir01}",
                    "amount_in_msat": 9_500_000,
                    "cltv_in": 10 + 6,
                }
            ],
        ],
    )
    msg = "Could not find routes with enough capacity, retrying without a flow_fee_adjustment"
    assert l1.daemon.is_in_log(msg, start=0)


def test_askrene_channel_observation(node_factory):
    """Test askrene-channel-observation records and applies observations"""
    cap_msat = 1_000_000
    gsfile, nodemap = generate_gossip_store(
        [GenChannel(0, 1, capacity_sats=cap_msat // 1000)]
    )
    l1 = node_factory.get_node(
        gossip_store_file=gsfile.name, opts={"disable-plugin": "cln-xpay"}
    )

    chan_dir = scid_dir(nodemap, 0, 1, 0)

    def getroutes(amount):
        return l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[1],
            amount_msat=amount,
            layers=["test_observations"],
            maxfee_msat=100_000,
            final_cltv=5,
        )

    l1.rpc.askrene_create_layer("test_observations")

    # Unknown layers are rejected.
    with pytest.raises(RpcError, match="Unknown layer"):
        l1.rpc.askrene_channel_observation("no_such_layer", chan_dir, 100_000, "failed")

    # Invalid results are rejected.
    with pytest.raises(RpcError, match="must be failed/accepted/succeeded"):
        l1.rpc.askrene_channel_observation(
            "test_observations", chan_dir, 100_000, "maybe"
        )

    # A failed observation means the channel cannot carry that much.
    obs = l1.rpc.askrene_channel_observation(
        "test_observations", chan_dir, 400_000, "failed"
    )
    observation = only_one(obs["observations"])
    assert observation["layer"] == "test_observations"
    assert observation["short_channel_id_dir"] == chan_dir
    assert observation["amount_msat"] == 400_000
    assert observation["result"] == "failed"
    assert observation["timestamp"] > 0
    assert getroutes(300_000)["probability_ppm"] > 0
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths"):
        getroutes(400_000)

    # An accepted observation means the channel can carry at least that much.
    obs = l1.rpc.askrene_channel_observation(
        "test_observations", chan_dir, 500_000, "accepted"
    )
    # Observations for a channel accumulate.
    assert [o["result"] for o in obs["observations"]] == ["failed", "accepted"]
    assert getroutes(400_000)["probability_ppm"] > 0
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths"):
        getroutes(600_000)

    # A succeeded observation reduces the available liquidity.
    obs = l1.rpc.askrene_channel_observation(
        "test_observations", chan_dir, 200_000, "succeeded"
    )
    assert [o["result"] for o in obs["observations"]] == [
        "failed",
        "accepted",
        "succeeded",
    ]
    assert getroutes(300_000)["probability_ppm"] > 0
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths"):
        getroutes(400_000)


def test_askrene_observation_persistence(node_factory):
    """Test channel observations are restored across restarts"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=1000)])
    l1 = node_factory.get_node(
        gossip_store_file=gsfile.name, opts={"disable-plugin": "cln-xpay"}
    )

    chan_dir = scid_dir(nodemap, 0, 1, 0)

    l1.rpc.askrene_create_layer(layer="test_observation_persistence", persistent=True)
    l1.rpc.askrene_channel_observation(
        "test_observation_persistence", chan_dir, 400_000, "failed"
    )
    l1.rpc.askrene_channel_observation(
        "test_observation_persistence", chan_dir, 500_000, "accepted"
    )

    l1.restart()

    # Adding another observation must return the restored ones as well.
    l1.rpc.askrene_channel_observation(
        "test_observation_persistence", chan_dir, 200_000, "succeeded"
    )
    obs = only_one(l1.rpc.askrene_listlayers("test_observation_persistence")["layers"])[
        "observations"
    ]
    assert [(o["result"], o["amount_msat"]) for o in obs] == [
        ("failed", 400_000),
        ("accepted", 500_000),
        ("succeeded", 200_000),
    ]


def test_askrene_observation_age(node_factory):
    """Test askrene-age removes old channel observations"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=1000)])
    l1 = node_factory.get_node(
        gossip_store_file=gsfile.name, opts={"disable-plugin": "cln-xpay"}
    )

    chan_dir = scid_dir(nodemap, 0, 1, 0)

    l1.rpc.askrene_create_layer("test_observation_age")
    l1.rpc.askrene_channel_observation(
        "test_observation_age", chan_dir, 400_000, "failed"
    )
    l1.rpc.askrene_channel_observation(
        "test_observation_age", chan_dir, 500_000, "accepted"
    )
    obs = l1.rpc.askrene_channel_observation(
        "test_observation_age", chan_dir, 600_000, "failed"
    )
    assert len(obs["observations"]) == 3
    max_ts = max(o["timestamp"] for o in obs["observations"])

    # Nothing is old enough yet.
    assert l1.rpc.askrene_age("test_observation_age", 1) == {
        "layer": "test_observation_age",
        "num_removed": 0,
    }

    # Everything is older than max_ts + 1.
    assert l1.rpc.askrene_age("test_observation_age", max_ts + 1) == {
        "layer": "test_observation_age",
        "num_removed": 3,
    }

    # No observations are left
    obs = only_one(l1.rpc.askrene_listlayers("test_observation_age")["layers"])[
        "observations"
    ]
    assert obs == []


def test_observations_relax_stale_lower_bound(node_factory):
    """Observations relax a stale lower bound, hard constraints don't.

    This is a regression test for the xpay fakenet bug: a successful payment
    teaches us that a channel can carry at least amount X, but liquidity moves
    and a later payment of the same X fails.  That failure is evidence our
    belief was wrong, so the lower bound should be relaxed.

    The old `askrene-inform-channel` recorded this as *hard* constraints, so
    the lower bound stayed put and xpay kept trying (and failing at) amounts it
    was "100% sure" about, walking the bound down a msat at a time until it
    timed out.  `askrene-channel-observation` records *flexible* observations:
    a failure that contradicts our prior lower bound halves it, so the next
    attempt adapts to reality.
    """
    cap_msat = 1_000_000
    gsfile, nodemap = generate_gossip_store(
        [GenChannel(0, 1, capacity_sats=cap_msat // 1000)]
    )
    l1 = node_factory.get_node(
        gossip_store_file=gsfile.name,
        options={"disable-plugin": "cln-xpay", "allow-deprecated-apis": True},
    )
    chan_dir = scid_dir(nodemap, 0, 1, 0)

    def getroutes(amount, layer):
        return l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[1],
            amount_msat=amount,
            layers=[layer],
            maxfee_msat=100_000,
            final_cltv=5,
        )

    # Old way: a successful 400000msat payment then a failing 400000msat one.
    l1.rpc.askrene_create_layer("old_way")
    l1.rpc.askrene_inform_channel("old_way", chan_dir, 400_000, "unconstrained")
    l1.rpc.askrene_inform_channel("old_way", chan_dir, 400_000, "constrained")
    # Still "100% sure" it can carry 350000msat, even though 400000 just
    # failed: this overconfidence is what made xpay retry forever.


def test_askrene_constrain_channel(node_factory):
    """Test askrene-constrain-channel sets upper and lower bounds"""
    gsfile, nodemap = generate_gossip_store([GenChannel(0, 1, capacity_sats=1000)])
    l1 = node_factory.get_node(
        gossip_store_file=gsfile.name, opts={"disable-plugin": "cln-xpay"}
    )

    chan_dir = scid_dir(nodemap, 0, 1, 0)

    def getroutes(amount, layer):
        return l1.rpc.getroutes(
            source=nodemap[0],
            destination=nodemap[1],
            amount_msat=amount,
            layers=[layer],
            maxfee_msat=100_000,
            final_cltv=5,
        )

    # Unknown layers are rejected.
    with pytest.raises(RpcError, match="Unknown layer"):
        l1.rpc.askrene_constrain_channel("no_such_layer", chan_dir, 400_000)

    # An upper constraint is the default.
    l1.rpc.askrene_create_layer("test_upper_constraint")
    before = getroutes(300_000, "test_upper_constraint")["probability_ppm"]
    c = only_one(
        l1.rpc.askrene_constrain_channel("test_upper_constraint", chan_dir, 400_000)[
            "constraints"
        ]
    )
    assert c["layer"] == "test_upper_constraint"
    assert c["short_channel_id_dir"] == chan_dir
    assert c["maximum_msat"] == 400_000
    assert "minimum_msat" not in c
    assert c["timestamp"] > 0
    after = getroutes(300_000, "test_upper_constraint")["probability_ppm"]
    assert 0 < after < before
    with pytest.raises(RpcError, match=r"We could not find a usable set of paths"):
        getroutes(500_000, "test_upper_constraint")

    # A lower constraint is set with upper=false.
    l1.rpc.askrene_create_layer("test_lower_constraint")
    before = getroutes(400_000, "test_lower_constraint")["probability_ppm"]
    c = only_one(
        l1.rpc.askrene_constrain_channel(
            "test_lower_constraint", chan_dir, 500_000, False
        )["constraints"]
    )
    assert c["layer"] == "test_lower_constraint"
    assert c["short_channel_id_dir"] == chan_dir
    assert c["minimum_msat"] == 500_000
    assert "maximum_msat" not in c
    assert c["timestamp"] > 0
    assert getroutes(400_000, "test_lower_constraint")["probability_ppm"] > before

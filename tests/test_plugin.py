from bitcoin.rpc import RawProxy
from collections import OrderedDict
from datetime import datetime
from fixtures import *  # noqa: F401,F403
from hashlib import sha256
from pyln.client import RpcError, Millisatoshi
from pyln.proto import Invoice
from pyln.proto.onion import TlvPayload
from pyln.testing.utils import FUNDAMOUNT
from utils import (
    only_one, sync_blockheight, TIMEOUT, wait_for, TEST_NETWORK,
    expected_peer_features, expected_node_features,
    expected_channel_features, account_balance,
    check_coin_moves, first_channel_id, EXPERIMENTAL_DUAL_FUND,
    mine_funding_to_announce, VALGRIND, first_scid,
    serialize_payload_tlv, tu64_encode
)
from tests.test_wallet import HsmTool, write_all, WAIT_TIMEOUT

import ast
import copy
import json
import logging
import os
import pytest
import random
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import unittest

# bwatch is opt-in (--experimental-bwatch); also speed up polling for tests.
# rescan=0 because a startup rescan re-arms every perennial wallet watch and
# triggers a rescan loop that drops in-memory reservation state.
BWATCH_OPTS = {'experimental-bwatch': None, 'bwatch-poll-interval': 500,
               'rescan': 0}


def wait_bwatch_caught_up(node, timeout=TIMEOUT):
    """Wait until bwatch has caught up to the chain tip and is idle.

    After restart, height replayed from the datastore skips the "First poll"
    debug line; both paths eventually emit "No block change" once idle.
    """
    node.daemon.wait_for_log(
        r'First poll: init at block|No block change, current_height remains',
        timeout=timeout,
    )
    node.daemon.wait_for_log(r'No block change', timeout=timeout)


def test_option_passthrough(node_factory, directory):
    """ Ensure that registering options works.

    First attempts without the plugin and then with the plugin.
    Then a plugin tries to register the same option "name" again, fails startup.
    """
    plugin_path = os.path.join(os.getcwd(), 'contrib/plugins/helloworld.py')
    plugin_path2 = os.path.join(os.getcwd(), 'tests/plugins/options.py')

    help_out = subprocess.check_output([
        'lightningd/lightningd',
        '--lightning-dir={}'.format(directory),
        '--help'
    ]).decode('utf-8')
    assert('--greeting' not in help_out)

    help_out = subprocess.check_output([
        'lightningd/lightningd',
        '--lightning-dir={}'.format(directory),
        '--plugin={}'.format(plugin_path),
        '--help'
    ]).decode('utf-8')
    assert('--greeting' in help_out)

    # Now try to see if it gets accepted, would fail to start if the
    # option didn't exist
    l1 = node_factory.get_node(options={'plugin': plugin_path, 'greeting': 'Ciao'})
    l1.stop()

    with pytest.raises(subprocess.CalledProcessError):
        err_out = subprocess.run([
            'lightningd/lightningd',
            '--lightning-dir={}'.format(directory),
            '--plugin={}'.format(plugin_path),
            '--plugin={}'.format(plugin_path2),
            '--help'
        ], capture_output=True, check=True).stderr.decode('utf-8')

        # first come first serve
        assert("error starting plugin '{}': option name 'greeting' is already taken".format(plugin_path2) in err_out)


def test_option_types(node_factory):
    """Ensure that desired types of options are
       respected in output """

    plugin_path = os.path.join(os.getcwd(), 'tests/plugins/options.py')
    l1 = node_factory.get_node(options={
        'plugin': plugin_path,
        'str_opt': 'ok',
        'int_opt': 22,
        'bool_opt': True,
    })

    assert l1.daemon.is_in_log(r"option str_opt ok <class 'str'>")
    assert l1.daemon.is_in_log(r"option int_opt 22 <class 'int'>")
    assert l1.daemon.is_in_log(r"option bool_opt True <class 'bool'>")
    # flag options aren't passed through if not flagged on
    assert not l1.daemon.is_in_log(r"option flag_opt")
    l1.stop()

    # A blank bool_opt should default to false
    l1 = node_factory.get_node(options={
        'plugin': plugin_path, 'str_opt': 'ok',
        'int_opt': 22,
        'bool_opt': 'true',
        'flag_opt': None,
    })

    assert l1.daemon.is_in_log(r"option bool_opt True <class 'bool'>")
    assert l1.daemon.is_in_log(r"option flag_opt True <class 'bool'>")
    l1.stop()

    # What happens if we give it a bad bool-option?
    l1 = node_factory.get_node(options={
        'plugin': plugin_path,
        'str_opt': 'ok',
        'int_opt': 22,
        'bool_opt': '!',
    }, may_fail=True, start=False)

    # the node should fail after start, and we get a stderr msg
    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    assert l1.daemon.wait() == 1
    wait_for(lambda: l1.daemon.is_in_stderr("--bool_opt=!: Invalid argument '!'"))

    # What happens if we give it a bad int-option?
    l1 = node_factory.get_node(options={
        'plugin': plugin_path,
        'str_opt': 'ok',
        'int_opt': 'notok',
        'bool_opt': True,
    }, may_fail=True, start=False)

    # the node should fail after start, and we get a stderr msg
    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    assert l1.daemon.wait() == 1
    assert l1.daemon.is_in_stderr("--int_opt=notok: 'notok' is not a number")

    # We no longer allow '1' or '0' as boolean options
    l1 = node_factory.get_node(options={
        'plugin': plugin_path,
        'str_opt': 'ok',
        'bool_opt': '1',
    }, may_fail=True, start=False)

    # the node should fail after start, and we get a stderr msg
    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    assert l1.daemon.wait() == 1
    assert l1.daemon.is_in_stderr("--bool_opt=1: Invalid argument '1'")

    # Flag opts shouldn't allow any input
    l1 = node_factory.get_node(options={
        'plugin': plugin_path,
        'str_opt': 'ok',
        'int_opt': 11,
        'bool_opt': True,
        'flag_opt': True,
    }, may_fail=True, start=False)

    # the node should fail after start, and we get a stderr msg
    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    assert l1.daemon.wait() == 1
    assert l1.daemon.is_in_stderr("--flag_opt=True: doesn't allow an argument")

    l1 = node_factory.get_node(options={
        'plugin': plugin_path,
        'str_optm': ['ok', 'ok2'],
        'int_optm': [11, 12, 13],
    })

    assert l1.daemon.is_in_log(r"option str_optm \['ok', 'ok2'\] <class 'list'>")
    assert l1.daemon.is_in_log(r"option int_optm \[11, 12, 13\] <class 'list'>")
    l1.stop()


def test_millisatoshi_passthrough(node_factory):
    """ Ensure that Millisatoshi arguments and return work.
    """
    plugin_path = os.path.join(os.getcwd(), 'tests/plugins/millisatoshis.py')
    l1 = node_factory.get_node(options={'plugin': plugin_path, 'log-level': 'io'})

    # By keyword (plugin literally returns Millisatoshi, which becomes a string)
    ret = l1.rpc.call('echo', {'msat': Millisatoshi(17), 'not_an_msat': '22msat'})['echo_msat']
    assert Millisatoshi(ret) == Millisatoshi(17)

    # By position
    ret = l1.rpc.call('echo', [Millisatoshi(18), '22msat'])['echo_msat']
    assert Millisatoshi(ret) == Millisatoshi(18)


def test_rpc_passthrough(node_factory):
    """Starting with a plugin exposes its RPC methods.

    First check that the RPC method appears in the help output and
    then try to call it.

    """
    plugin_path = os.path.join(os.getcwd(), 'contrib/plugins/helloworld.py')
    l1 = node_factory.get_node(options={'plugin': plugin_path, 'greeting': 'Ciao'})

    # Make sure that the 'hello' command that the helloworld.py plugin
    # has registered is available.
    cmd = [hlp for hlp in l1.rpc.help()['help'] if 'hello' in hlp['command']]
    assert(len(cmd) == 1)

    # Make sure usage message is present.
    assert only_one(l1.rpc.help('hello')['help'])['command'].startswith('hello [name]')
    # While we're at it, let's check that helloworld.py is logging
    # correctly via the notifications plugin->lightningd
    assert l1.daemon.is_in_log('Plugin helloworld.py initialized')

    # Now try to call it and see what it returns:
    greet = l1.rpc.hello(name='World')
    assert(greet == "Ciao World")
    with pytest.raises(RpcError):
        l1.rpc.fail()

    # Try to call a method without enough arguments
    with pytest.raises(RpcError, match="processing bye: missing a required"
                                       " argument"):
        l1.rpc.bye()


def test_plugin_dir(node_factory):
    """--plugin-dir works"""
    plugin_dir = os.path.join(os.getcwd(), 'contrib/plugins')
    node_factory.get_node(options={'plugin-dir': plugin_dir, 'greeting': 'Mars'})


def test_plugin_slowinit(node_factory):
    """Tests that the 'plugin' RPC command times out if plugin doesnt respond"""
    timeout_secs = 30 if VALGRIND else 10
    os.environ['SLOWINIT_TIME'] = str(timeout_secs + 5)
    l1 = node_factory.get_node(options={'dev-plugin-startup-timeout-secs': timeout_secs})

    with pytest.raises(RpcError, match=': timed out before replying to init'):
        l1.rpc.plugin_start(os.path.join(os.getcwd(), "tests/plugins/slow_init.py"))

    # It's not actually configured yet, see what happens;
    # make sure 'rescan' and 'list' controls dont crash
    l1.rpc.plugin_rescan()
    l1.rpc.plugin_list()


def test_plugin_command(node_factory):
    """Tests the 'plugin' RPC command"""
    l1 = node_factory.get_node()

    # Make sure that the 'hello' command from the helloworld.py plugin
    # is not available.
    cmd = [hlp for hlp in l1.rpc.help()["help"] if "hello" in hlp["command"]]
    assert(len(cmd) == 0)

    # Add the 'contrib/plugins' test dir
    l1.rpc.plugin_startdir(directory=os.path.join(os.getcwd(), "contrib/plugins"))
    # Make sure that the 'hello' command from the helloworld.py plugin
    # is now available.
    cmd = [hlp for hlp in l1.rpc.help()["help"] if "hello" in hlp["command"]]
    assert(len(cmd) == 1)

    # Make sure 'rescan' and 'list' subcommands dont crash
    l1.rpc.plugin_rescan()
    l1.rpc.plugin_list()

    # Make sure the plugin behaves normally after stop and restart
    assert("Successfully stopped helloworld.py."
           == l1.rpc.plugin_stop(plugin="helloworld.py")["result"])
    l1.daemon.wait_for_log(r"Killing plugin: stopped by lightningd via RPC")
    l1.rpc.plugin_start(plugin=os.path.join(os.getcwd(), "contrib/plugins/helloworld.py"))
    l1.daemon.wait_for_log(r"Plugin helloworld.py initialized")
    assert("Hello world" == l1.rpc.call(method="hello"))

    # Now stop the helloworld plugin
    assert("Successfully stopped helloworld.py."
           == l1.rpc.plugin_stop(plugin="helloworld.py")["result"])
    l1.daemon.wait_for_log(r"Killing plugin: stopped by lightningd via RPC")
    # Make sure that the 'hello' command from the helloworld.py plugin
    # is not available anymore.
    cmd = [hlp for hlp in l1.rpc.help()["help"] if "hello" in hlp["command"]]
    assert(len(cmd) == 0)

    # Test that we cannot start a plugin with 'dynamic' set to False in
    # getmanifest
    with pytest.raises(RpcError, match=r"Not a dynamic plugin"):
        l1.rpc.plugin_start(plugin=os.path.join(os.getcwd(), "tests/plugins/static.py"))

    # Test that we cannot stop a started plugin with 'dynamic' flag set to
    # False
    l2 = node_factory.get_node(options={
        "plugin": os.path.join(os.getcwd(), "tests/plugins/static.py"),
        "dev-plugin-startup-timeout-secs": 30 if VALGRIND else 10,
    })
    with pytest.raises(RpcError, match=r"static.py cannot be managed when lightningd is up"):
        l2.rpc.plugin_stop(plugin="static.py")

    # Test that we don't crash when starting a broken plugin
    with pytest.raises(RpcError, match=r": exited before replying to getmanifest"):
        l2.rpc.plugin_start(plugin=os.path.join(os.getcwd(), "tests/plugins/broken.py"))

    with pytest.raises(RpcError, match=r': timed out before replying to getmanifest'):
        l2.rpc.plugin_start(os.path.join(os.getcwd(), 'contrib/plugins/fail/failtimeout.py'))

    # Test that we can add a directory with more than one new plugin in it.
    try:
        l1.rpc.plugin_startdir(os.path.join(os.getcwd(), "contrib/plugins"))
    except RpcError:
        pass

    # Usually, it crashes after the above return.
    l1.rpc.stop()


def test_plugin_fail_on_startup(node_factory):
    for crash in ('during_init', 'before_start', 'during_getmanifest'):
        os.environ['BROKEN_CRASH'] = crash
        l1 = node_factory.get_node(options={'plugin': os.path.join(os.getcwd(), "tests/plugins/broken.py")})
        # This can happen before 'Server started with public key' msg
        l1.daemon.logsearch_start = 0
        l1.daemon.wait_for_log('plugin-broken.py: Traceback')

    # Make sure they don't die *after* the message!
    time.sleep(30)


def test_plugin_disable(node_factory):
    """--disable-plugin works"""
    plugin_dir = os.path.join(os.getcwd(), 'contrib/plugins')
    # We used to need plugin-dir before disable-plugin!
    l1 = node_factory.get_node(options=OrderedDict([('plugin-dir', plugin_dir),
                                                    ('disable-plugin',
                                                     '{}/helloworld.py'
                                                     .format(plugin_dir))]))
    with pytest.raises(RpcError):
        l1.rpc.hello(name='Sun')
    assert l1.daemon.is_in_log('helloworld.py: disabled via disable-plugin')
    l1.stop()

    # Also works by basename.
    l1 = node_factory.get_node(options=OrderedDict([('plugin-dir', plugin_dir),
                                                    ('disable-plugin',
                                                     'helloworld.py')]))
    with pytest.raises(RpcError):
        l1.rpc.hello(name='Sun')
    assert l1.daemon.is_in_log('helloworld.py: disabled via disable-plugin')
    l1.stop()

    # Other order also works!
    l1 = node_factory.get_node(options=OrderedDict([('disable-plugin',
                                                     'helloworld.py'),
                                                    ('plugin-dir', plugin_dir)]))
    with pytest.raises(RpcError):
        l1.rpc.hello(name='Sun')
    assert l1.daemon.is_in_log('helloworld.py: disabled via disable-plugin')
    l1.stop()

    # Both orders of explicit specification work.
    l1 = node_factory.get_node(options=OrderedDict([('disable-plugin',
                                                     'helloworld.py'),
                                                    ('plugin',
                                                     '{}/helloworld.py'
                                                     .format(plugin_dir))]))
    with pytest.raises(RpcError):
        l1.rpc.hello(name='Sun')
    assert l1.daemon.is_in_log('helloworld.py: disabled via disable-plugin')
    l1.stop()

    # Both orders of explicit specification work.
    l1 = node_factory.get_node(options=OrderedDict([('plugin',
                                                     '{}/helloworld.py'
                                                     .format(plugin_dir)),
                                                    ('disable-plugin',
                                                     'helloworld.py')]))
    with pytest.raises(RpcError):
        l1.rpc.hello(name='Sun')
    assert l1.daemon.is_in_log('helloworld.py: disabled via disable-plugin')

    # Still disabled if we load directory.
    l1.rpc.plugin_startdir(directory=os.path.join(os.getcwd(), "contrib/plugins"))
    l1.daemon.wait_for_log('helloworld.py: disabled via disable-plugin')
    l1.stop()

    # Check that list works
    l1 = node_factory.get_node(options={'disable-plugin':
                                        ['something-else.py', 'helloworld.py']})

    assert l1.rpc.listconfigs()['configs']['disable-plugin'] == {'values_str': ['something-else.py', 'helloworld.py'], 'sources': ['cmdline', 'cmdline']}


def test_plugin_hook(node_factory, executor):
    """The helloworld plugin registers a htlc_accepted hook.

    The hook will sleep for a few seconds and log a
    message. `lightningd` should wait for the response and only then
    complete the payment.

    """
    l1, l2 = node_factory.line_graph(2, opts={'plugin': os.path.join(os.getcwd(), 'contrib/plugins/helloworld.py')})
    start_time = time.time()
    f = executor.submit(l1.pay, l2, 100000)
    l2.daemon.wait_for_log(r'on_htlc_accepted called')

    # The hook will sleep for 20 seconds before answering, so `f`
    # should take at least that long.
    f.result()
    end_time = time.time()
    assert(end_time >= start_time + 20)


def test_plugin_connect_notifications(node_factory):
    """ test 'connect' and 'disconnect' notifications
    """
    l1, l2 = node_factory.get_nodes(2, opts={'plugin': os.path.join(os.getcwd(), 'contrib/plugins/helloworld.py')})

    l1.connect(l2)
    l1.daemon.wait_for_log(r'Received connect event')
    l2.daemon.wait_for_log(r'Received connect event')

    l2.rpc.disconnect(l1.info['id'])
    l1.daemon.wait_for_log(r'Received disconnect event')
    l2.daemon.wait_for_log(r'Received disconnect event')


def test_failing_plugins(directory):
    fail_plugins = [
        os.path.join(os.getcwd(), 'contrib/plugins/fail/failtimeout.py'),
        os.path.join(os.getcwd(), 'contrib/plugins/fail/doesnotexist.py'),
    ]

    for p in fail_plugins:
        with pytest.raises(subprocess.CalledProcessError):
            subprocess.check_output([
                'lightningd/lightningd',
                '--developer',
                '--dev-plugin-startup-timeout-secs=10',
                '--lightning-dir={}'.format(directory),
                '--plugin={}'.format(p),
                '--help',
            ])


def test_pay_plugin(node_factory):
    l1, l2 = node_factory.line_graph(2, opts={"allow-deprecated-apis": True})
    inv = l2.rpc.invoice(123000, 'label', 'description', 3700)

    res = l1.rpc.pay(bolt11=inv['bolt11'])
    assert res['status'] == 'complete'

    with pytest.raises(RpcError, match=r'missing required parameter'):
        l1.rpc.call('pay')

    # Make sure usage messages are present.
    msg = 'pay (DEPRECATED!) invstring [amount_msat] [label] [riskfactor] [maxfeepercent] '\
          '[retry_for] [maxdelay] [exemptfee] [localinvreqid] [exclude] '\
          '[maxfee] [description] [partial_msat]'
    # We run with --developer:
    msg += ' [dev_use_shadow]'
    assert only_one(l1.rpc.help('pay')['help'])['command'] == msg


def test_keysend_plugin(node_factory):
    l1, l2 = node_factory.line_graph(2, opts={'allow-deprecated-apis': True})

    with pytest.raises(RpcError, match=r'missing required parameter'):
        l1.rpc.call('keysend')

    # Make sure usage messages are present.
    msg = 'keysend (DEPRECATED!) destination amount_msat [label] [maxfeepercent] [retry_for] '\
          '[maxdelay] [exemptfee] [extratlvs] [routehints] [maxfee]'
    # We run with --developer:
    msg += ' [dev_use_shadow]'
    assert only_one(l1.rpc.help('keysend')['help'])['command'] == msg


def test_plugin_connected_hook_chaining(node_factory):
    """ l1 uses the logger_a, reject and logger_b plugin.

    l1 is configured to accept connections from l2, but not from l3.
    we check that logger_a is always called and logger_b only for l2.
    """
    opts = [{'plugin':
             [os.path.join(os.getcwd(),
                           'tests/plugins/peer_connected_logger_a.py'),
              os.path.join(os.getcwd(),
                           'tests/plugins/reject.py'),
              os.path.join(os.getcwd(),
                           'tests/plugins/peer_connected_logger_b.py')],
             'allow_warning': True},
            {},
            {'allow_warning': True}]

    l1, l2, l3 = node_factory.get_nodes(3, opts=opts)
    l2id = l2.info['id']
    l3id = l3.info['id']
    l1.rpc.reject(l3.info['id'])

    l2.connect(l1)
    l1.daemon.wait_for_logs([
        f"peer_connected_logger_a {l2id}",
        f"{l2id} is allowed",
        f"peer_connected_logger_b {l2id}"
    ])
    assert len(l1.rpc.listpeers(l2id)['peers']) == 1

    # If reject happens fast enough, connect fails with "disconnected
    # during connection"
    try:
        l3.connect(l1)
    except RpcError as err:
        assert "disconnected during connection" in err.error['message']

    l1.daemon.wait_for_logs([
        f"peer_connected_logger_a {l3id}",
        f"{l3id} is in reject list"
    ])

    # FIXME: this error occurs *after* connection, so we connect then drop.
    l3.daemon.wait_for_log(r"-connectd: peer_in WIRE_WARNING")
    l3.daemon.wait_for_log(r"You are in reject list")

    def check_disconnect():
        peers = l1.rpc.listpeers(l3id)['peers']
        return peers == [] or not peers[0]['connected']

    wait_for(check_disconnect)
    assert not l1.daemon.is_in_log(f"peer_connected_logger_b {l3id}")


def test_plugin_connected_hook_disconnect_crash(node_factory, executor):
    """A peer disconnnects between plugin hook invocations"""
    opts = [{},
            {'plugin':
             [os.path.join(os.getcwd(),
                           'tests/plugins/peer_connected_logger_a.py'),
              os.path.join(os.getcwd(),
                           'tests/plugins/peer_connected_logger_b.py')],
             'logger_a_sleep': True},
            ]

    l1, l2 = node_factory.get_nodes(2, opts=opts)
    executor.submit(l1.rpc.connect, l2.info['id'], 'localhost', l2.port)
    l2.daemon.wait_for_log(f'plugin-peer_connected_logger_a.py: peer_connected_logger_a {l1.info["id"]}')
    l1.stop()

    # Now make first plugin continue...
    open(os.path.join(l2.daemon.lightning_dir, TEST_NETWORK, "unsleep"), "w").close()

    # Should get log from second
    l2.daemon.wait_for_log(f'plugin-peer_connected_logger_b.py: peer_connected_logger_b {l1.info["id"]}')


def test_peer_connected_remote_addr(node_factory):
    """This tests the optional tlv `remote_addr` being passed to a plugin.

    The optional tlv `remote_addr` should only be visible to the initiator l1.
    """
    pluginpath = os.path.join(os.getcwd(), 'tests/plugins/peer_connected_logger_a.py')
    l1, l2 = node_factory.get_nodes(2, opts={
        'plugin': pluginpath,
        'dev-allow-localhost': None})
    l1id = l1.info['id']
    l2id = l2.info['id']

    l1.connect(l2)
    l1log = l1.daemon.wait_for_log(f"peer_connected_logger_a {l2id}")
    l2log = l2.daemon.wait_for_log(f"peer_connected_logger_a {l1id}")

    # the log entries are followed by the peer_connected payload as dict {} like:
    # {'id': '022d223...', 'direction': 'out', 'addr': '127.0.0.1:35289',
    #  'remote_addr': '127.0.0.1:59582', 'features': '8808226aa2'}
    l1payload = eval(l1log[l1log.find('{'):])
    l2payload = eval(l2log[l2log.find('{'):])

    # check that l1 sees its remote_addr as l2 sees l1
    assert(l1payload['remote_addr'] == l2payload['addr'])
    assert(not l2payload.get('remote_addr'))  # l2 can't see a remote_addr


def test_async_rpcmethod(node_factory, executor):
    """This tests the async rpcmethods.

    It works in conjunction with the `asynctest` plugin which stashes
    requests and then resolves all of them on the fifth call.
    """
    l1 = node_factory.get_node(options={'plugin': os.path.join(os.getcwd(), 'tests/plugins/asynctest.py')})

    results = []
    for i in range(10):
        results.append(executor.submit(l1.rpc.asyncqueue))

    time.sleep(3)

    # None of these should have returned yet
    assert len([r for r in results if r.done()]) == 0

    # This last one triggers the release and all results should be 42,
    # since the last number is returned for all
    l1.rpc.asyncflush(42)

    assert [r.result() for r in results] == [42] * len(results)


@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3', "Only sqlite3 implements the db_write_hook currently")
def test_db_hook(node_factory, executor):
    """This tests the db hook."""
    dbfile = os.path.join(node_factory.directory, "dblog.sqlite3")
    l1 = node_factory.get_node(options={**BWATCH_OPTS,
                                        'plugin': os.path.join(os.getcwd(), 'tests/plugins/dblog.py'),
                                        'dblog-file': dbfile})

    # It should see the db being created, and sometime later actually get
    # initted.
    # This precedes startup, so needle already past
    assert l1.daemon.is_in_log(r'plugin-dblog.py: deferring \d+ commands')
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log('plugin-dblog.py: replaying pre-init data:')
    l1.daemon.wait_for_log('plugin-dblog.py: CREATE TABLE version \\(version INTEGER\\)')
    l1.daemon.wait_for_log("plugin-dblog.py: initialized.* 'startup': True")

    # bwatch's first block-history write is async; if we stop before it runs,
    # the main DB can diverge from dblog's mirror (hook may not run in time).
    wait_bwatch_caught_up(l1)

    l1.stop()

    # Databases should be identical.
    db1 = sqlite3.connect(os.path.join(l1.daemon.lightning_dir, TEST_NETWORK, 'lightningd.sqlite3'))
    db2 = sqlite3.connect(dbfile)

    assert [x for x in db1.iterdump()] == [x for x in db2.iterdump()]


@unittest.skipIf(os.getenv('TEST_DB_PROVIDER', 'sqlite3') != 'sqlite3', "Only sqlite3 implements the db_write_hook currently")
def test_db_hook_multiple(node_factory, executor):
    """This tests the db hook for multiple-plugin case."""
    dbfile = os.path.join(node_factory.directory, "dblog.sqlite3")
    l1 = node_factory.get_node(options={**BWATCH_OPTS,
                                        'plugin': os.path.join(os.getcwd(), 'tests/plugins/dblog.py'),
                                        'important-plugin': os.path.join(os.getcwd(), 'tests/plugins/dbdummy.py'),
                                        'dblog-file': dbfile})

    # It should see the db being created, and sometime later actually get
    # initted.
    # This precedes startup, so needle already past
    assert l1.daemon.is_in_log(r'plugin-dblog.py: deferring \d+ commands')
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log('plugin-dblog.py: replaying pre-init data:')
    l1.daemon.wait_for_log('plugin-dblog.py: CREATE TABLE version \\(version INTEGER\\)')
    l1.daemon.wait_for_log("plugin-dblog.py: initialized.* 'startup': True")

    wait_bwatch_caught_up(l1)

    l1.stop()

    # Databases should be identical.
    db1 = sqlite3.connect(os.path.join(l1.daemon.lightning_dir, TEST_NETWORK, 'lightningd.sqlite3'))
    db2 = sqlite3.connect(dbfile)

    assert [x for x in db1.iterdump()] == [x for x in db2.iterdump()]


def test_utf8_passthrough(node_factory, executor):
    def setup(plugin):
        @plugin.method("utf8")
        def echo(plugin, utf8):
            assert '\\u' not in utf8
            return {'utf8': utf8}

    l1 = node_factory.get_node(inline_plugin=setup, options={'log-level': 'io'})

    # This works because Python unmangles.
    res = l1.rpc.call('utf8', ['ナンセンス 1杯'])
    assert '\\u' not in res['utf8']
    assert res['utf8'] == 'ナンセンス 1杯'

    # Now, try native.
    out = subprocess.check_output(['cli/lightning-cli',
                                   '--network={}'.format(TEST_NETWORK),
                                   '--lightning-dir={}'
                                   .format(l1.daemon.lightning_dir),
                                   'utf8', 'ナンセンス 1杯']).decode('utf-8')
    assert '\\u' not in out
    assert out == '{\n   "utf8": "ナンセンス 1杯"\n}\n'


def test_invoice_payment_hook(node_factory):
    """ l1 uses the reject-payment plugin to reject invoices with odd preimages.
    """
    def setup(plugin):
        @plugin.hook('invoice_payment')
        def on_payment(payment, plugin, **kwargs):
            plugin.log("label={}".format(payment['label']))
            plugin.log("msat={}".format(payment['msat']))
            plugin.log("preimage={}".format(payment['preimage']))

            if payment['preimage'].endswith('0'):
                # WIRE_TEMPORARY_NODE_FAILURE = 0x2002
                return {'failure_message': "2002"}

            return {'result': 'continue'}

    l1 = node_factory.get_node()
    l2 = node_factory.get_node(inline_plugin=setup)
    node_factory.join_nodes([l1, l2])

    # This one works
    inv1 = l2.rpc.invoice(1230, 'label', 'description', preimage='1' * 64)
    l1.rpc.xpay(inv1['bolt11'])

    l2.daemon.wait_for_log('label=label')
    l2.daemon.wait_for_log('msat=')
    l2.daemon.wait_for_log('preimage=' + '1' * 64)

    # This one will be rejected.
    inv2 = l2.rpc.invoice(1230, 'label2', 'description', preimage='0' * 64)
    with pytest.raises(RpcError, match=r'Unexpected error \(temporary_node_failure\) from final node'):
        l1.rpc.xpay(inv2['bolt11'])

    l2.daemon.wait_for_log('label=label2')
    l2.daemon.wait_for_log('msat=')
    l2.daemon.wait_for_log('preimage=' + '0' * 64)


def test_invoice_payment_hook_hold(node_factory, executor):
    """ l1 uses the hold_invoice plugin to delay invoice payment.
    """
    opts = [{}, {'plugin': os.path.join(os.getcwd(), 'tests/plugins/hold_invoice.py')}]
    l1, l2 = node_factory.line_graph(2, opts=opts)

    inv1 = l2.rpc.invoice(1230, 'label', 'description', preimage='1' * 64)

    # This should block.
    f = executor.submit(l1.rpc.xpay, inv1['bolt11'])
    time.sleep(5)
    assert not f.done()

    open(os.path.join(l2.daemon.lightning_dir, TEST_NETWORK, "unhold"), "w").close()
    f.result(TIMEOUT)


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_openchannel_hook(node_factory, bitcoind):
    """ l2 uses the reject_odd_funding_amounts plugin to reject some openings.
    """
    def setup(plugin):
        from pyln.client import Millisatoshi

        def run_check(funding_amt_str):
            if Millisatoshi(funding_amt_str).to_satoshi() % 2 == 1:
                return {'result': 'reject', 'error_message': "I don't like odd amounts"}
            return {'result': 'continue'}

        @plugin.hook('openchannel')
        def on_openchannel(openchannel, plugin, **kwargs):
            plugin.log("{} VARS".format(len(openchannel.keys())))
            for k in sorted(openchannel.keys()):
                plugin.log("{}={}".format(k, openchannel[k]))
            return run_check(openchannel['funding_msat'])

        @plugin.hook('openchannel2')
        def on_openchannel2(openchannel2, plugin, **kwargs):
            plugin.log("{} VARS".format(len(openchannel2.keys())))
            for k in sorted(openchannel2.keys()):
                plugin.log("{}={}".format(k, openchannel2[k]))
            return run_check(openchannel2['their_funding_msat'])

    l1 = node_factory.get_node()
    l2 = node_factory.get_node(inline_plugin=setup)
    node_factory.join_nodes([l1, l2], fundchannel=False)
    l1.fundwallet(10**6)

    # Even amount: works.
    l1.rpc.fundchannel(l2.info['id'], 100000)

    # Make sure plugin got all the vars we expect
    expected = {
        'channel_flags': '1',
        'dust_limit_msat': 546000,
        'htlc_minimum_msat': 0,
        'id': l1.info['id'],
        'max_accepted_htlcs': '483',
        'max_htlc_value_in_flight_msat': 18446744073709551615,
        'to_self_delay': '5',
    }

    if 'anchors/even' in only_one(l1.rpc.listpeerchannels()['channels'])['channel_type']['names']:
        feerate = 3750
        expected['channel_type'] = r"{'bits': \[12, 22\], 'names': \['static_remotekey/even', 'anchors/even'\]}"
    else:
        feerate = 7500
        expected['channel_type'] = r"{'bits': \[12\], 'names': \['static_remotekey/even'\]}"
    if l2.config('experimental-dual-fund'):
        # openchannel2 var checks
        expected.update({
            'channel_id': '.*',
            'channel_max_msat': 2100000000000000000,
            'commitment_feerate_per_kw': feerate,
            'funding_feerate_per_kw': '7500',
            'feerate_our_max': '150000',
            'feerate_our_min': '1875',
            'locktime': '.*',
            'require_confirmed_inputs': False,
            'their_funding_msat': 100000000,
        })
    else:
        expected.update({
            'channel_reserve_msat': 1000000,
            'feerate_per_kw': feerate,
            'funding_msat': 100000000,
            'push_msat': 0,
        })

    l2.daemon.wait_for_log('inline-plugin.py: {} VARS'.format(len(expected)))
    for k, v in expected.items():
        assert l2.daemon.is_in_log('inline-plugin.py: {}={}'.format(k, v))

    # Close it.
    txid = only_one(l1.rpc.close(l2.info['id'])['txids'])
    bitcoind.generate_block(1, txid)
    wait_for(lambda: [c['state'] for c in l1.rpc.listpeerchannels(l2.info['id'])['channels']] == ['ONCHAIN'])

    # Odd amount: fails
    l1.connect(l2)
    with pytest.raises(RpcError, match=r"I don't like odd amounts"):
        l1.rpc.fundchannel(l2.info['id'], 100001)


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_openchannel_hook_error_handling(node_factory, bitcoind):
    """ l2 uses a plugin that should fatal() crash the node.

    This is because the plugin rejects a channel while
    also setting a close_to address which isn't allowed.
    """
    opts = {'plugin': os.path.join(os.getcwd(), 'tests/plugins/openchannel_hook_accepter.py')}
    # openchannel_reject_but_set_close_to.py')}
    l1 = node_factory.get_node()
    l2 = node_factory.get_node(options=opts,
                               expect_fail=True,
                               broken_log='lightningd: ',
                               may_fail=True)
    l1.connect(l2)
    l1.fundwallet(10**6)

    # next fundchannel should fail fatal() for l2
    with pytest.raises(RpcError, match=r'Owning subdaemon (openingd|dualopend) died'):
        l1.rpc.fundchannel(l2.info['id'], 100004)
    assert l2.daemon.is_in_log("BROKEN.*Plugin rejected openchannel[2]? but also set close_to")


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_openchannel_hook_chaining(node_factory, bitcoind):
    """ l2 uses a set of plugin that all use the openchannel_hook.

    We test that chaining works by using multiple plugins in a way
    that we check for the first plugin that rejects prevents from evaluating
    further plugin responses down the chain.

    """
    opts = [{}, {'plugin': [
        os.path.join(os.path.dirname(__file__), '..', 'tests/plugins/openchannel_hook_accept.py'),
        os.path.join(os.path.dirname(__file__), '..', 'tests/plugins/openchannel_hook_accepter.py'),
        os.path.join(os.path.dirname(__file__), '..', 'tests/plugins/openchannel_hook_reject.py')
    ]}]
    l1, l2 = node_factory.line_graph(2, fundchannel=False, opts=opts)
    l1.fundwallet(10**6)

    hook_msg = "openchannel2? hook rejects and says '"
    # 100005sat fundchannel should fail fatal() for l2
    # because hook_accepter.py rejects on that amount 'for a reason'
    with pytest.raises(RpcError, match=r'reject for a reason'):
        l1.rpc.fundchannel(l2.info['id'], 100005)

    assert l2.daemon.wait_for_log(hook_msg + "reject for a reason")
    # first plugin in the chain was called
    assert l2.daemon.is_in_log("accept on principle")
    # the third plugin must now not be called anymore
    assert not l2.daemon.is_in_log("reject on principle")

    assert only_one(l1.rpc.listpeers()['peers'])['connected']
    # 100000sat is good for hook_accepter, so it should fail 'on principle'
    # at third hook openchannel_reject.py
    with pytest.raises(RpcError, match=r'reject on principle'):
        l1.rpc.fundchannel(l2.info['id'], 100000)
    assert l2.daemon.wait_for_log(hook_msg + "reject on principle")


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_channel_state_changed_bilateral(node_factory, bitcoind):
    """ We open and close a channel and check notifications both sides.

    The misc_notifications.py plugin logs `channel_state_changed` events.
    """
    opts = {"plugin": os.path.join(os.getcwd(), "tests/plugins/misc_notifications.py")}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1_id = l1.rpc.getinfo()["id"]
    l2_id = l2.rpc.getinfo()["id"]
    cid = l1.get_channel_id(l2)
    scid = l1.get_channel_scid(l2)

    # a helper that gives us the next channel_state_changed log entry
    def wait_for_event(node):
        msg = node.daemon.wait_for_log("plugin-misc_notifications.py: channel_state_changed.*new_state.*")
        event = ast.literal_eval(re.findall(".*({.*}).*", msg)[0])
        return event

    # check channel 'opener' and 'closer' within this testcase ...
    assert(l1.rpc.listpeerchannels()['channels'][0]['opener'] == 'local')
    assert(l2.rpc.listpeerchannels()['channels'][0]['opener'] == 'remote')
    # the 'closer' should be missing initially
    assert 'closer' not in l1.rpc.listpeerchannels()['channels'][0]
    assert 'closer' not in l2.rpc.listpeerchannels()['channels'][0]

    if l1.config('experimental-dual-fund'):
        # Dual funded channels go through three state transitions.
        event1a, event1b, event1c = wait_for_event(l1), wait_for_event(l1), wait_for_event(l1)
        event2a, event2b, event2c = wait_for_event(l2), wait_for_event(l2), wait_for_event(l2)

        for ev in [event1a, event1b]:
            assert(ev['peer_id'] == l2_id)  # we only test these IDs the first time
            assert(ev['channel_id'] == cid)
            assert('short_channel_id' not in ev)  # Missing until locked in
            assert(ev['cause'] == "remote")

        for ev in [event2a, event2b]:
            assert(ev['peer_id'] == l1_id)  # we only test these IDs the first time
            assert(ev['channel_id'] == cid)
            assert('short_channel_id' not in ev)  # Missing until locked in
            assert(ev['cause'] == "remote")

        for ev in [event1a, event2a]:
            assert(ev['old_state'] == "DUALOPEND_OPEN_INIT")
            assert(ev['new_state'] == "DUALOPEND_OPEN_COMMIT_READY")
            assert(ev['message'] == "Ready to send our commitment sigs")

        for ev in [event1b, event2b]:
            assert(ev['old_state'] == "DUALOPEND_OPEN_COMMIT_READY")
            assert(ev['new_state'] == "DUALOPEND_OPEN_COMMITTED")
            assert(ev['message'] == "Commitment transaction committed")

        for ev in [event1c, event2c]:
            assert(ev['old_state'] == "DUALOPEND_OPEN_COMMITTED")
            assert(ev['new_state'] == "DUALOPEND_AWAITING_LOCKIN")
            assert(ev['message'] == "Sigs exchanged, waiting for lock-in")
    else:
        event1 = wait_for_event(l1)
        event2 = wait_for_event(l2)
        assert(event1['peer_id'] == l2_id)  # we only test these IDs the first time
        assert(event1['channel_id'] == cid)
        assert('short_channel_id' not in event1)  # Not present until locked in
        assert(event1['cause'] == "user")

        assert(event2['peer_id'] == l1_id)  # we only test these IDs the first time
        assert(event2['channel_id'] == cid)
        assert('short_channel_id' not in event2)  # Not present until locked in
        assert(event2['cause'] == "remote")

        for ev in [event1, event2]:
            'old_state' not in ev
            assert(ev['new_state'] == "CHANNELD_AWAITING_LOCKIN")
            assert(ev['message'] == "new channel opened")

    event1 = wait_for_event(l1)
    event2 = wait_for_event(l2)
    assert(event1['short_channel_id'] == scid)
    if l1.config('experimental-dual-fund'):
        assert(event1['old_state'] == "DUALOPEND_AWAITING_LOCKIN")
    else:
        assert(event1['old_state'] == "CHANNELD_AWAITING_LOCKIN")
    assert(event1['new_state'] == "CHANNELD_NORMAL")
    assert(event1['cause'] == "user")
    assert(event1['message'] == "Lockin complete")

    assert(event2['short_channel_id'] == scid)
    if l1.config('experimental-dual-fund'):
        assert(event2['old_state'] == "DUALOPEND_AWAITING_LOCKIN")
    else:
        assert(event2['old_state'] == "CHANNELD_AWAITING_LOCKIN")
    assert(event2['new_state'] == "CHANNELD_NORMAL")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Lockin complete")

    # also test the correctness of timestamps once
    assert(datetime.strptime(event1['timestamp'], '%Y-%m-%dT%H:%M:%S.%fZ'))
    assert(datetime.strptime(event2['timestamp'], '%Y-%m-%dT%H:%M:%S.%fZ'))

    # close channel and look for stateful events
    l1.rpc.close(scid)

    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "CHANNELD_NORMAL")
    assert(event1['new_state'] == "CHANNELD_SHUTTING_DOWN")
    assert(event1['cause'] == "user")
    assert(event1['message'] == "User or plugin invoked close command")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "CHANNELD_NORMAL")
    assert(event2['new_state'] == "CHANNELD_SHUTTING_DOWN")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Peer closes channel")

    # 'closer' should now be set accordingly ...
    assert(l1.rpc.listpeerchannels()['channels'][0]['closer'] == 'local')
    assert(l2.rpc.listpeerchannels()['channels'][0]['closer'] == 'remote')

    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "CHANNELD_SHUTTING_DOWN")
    assert(event1['new_state'] == "CLOSINGD_SIGEXCHANGE")
    assert(event1['cause'] == "user")
    assert(event1['message'] == "Start closingd")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "CHANNELD_SHUTTING_DOWN")
    assert(event2['new_state'] == "CLOSINGD_SIGEXCHANGE")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Start closingd")

    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "CLOSINGD_SIGEXCHANGE")
    assert(event1['new_state'] == "CLOSINGD_COMPLETE")
    assert(event1['cause'] == "user")
    assert(event1['message'] == "Closing complete")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "CLOSINGD_SIGEXCHANGE")
    assert(event2['new_state'] == "CLOSINGD_COMPLETE")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Closing complete")

    bitcoind.generate_block(99, wait_for_mempool=1)  # so it gets settled

    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "CLOSINGD_COMPLETE")
    assert(event1['new_state'] == "FUNDING_SPEND_SEEN")
    assert(event1['cause'] == "user")
    assert(event1['message'] == "Onchain funding spend")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "CLOSINGD_COMPLETE")
    assert(event2['new_state'] == "FUNDING_SPEND_SEEN")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Onchain funding spend")

    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "FUNDING_SPEND_SEEN")
    assert(event1['new_state'] == "ONCHAIN")
    assert(event1['cause'] == "user")
    assert(event1['message'] == "Onchain init reply")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "FUNDING_SPEND_SEEN")
    assert(event2['new_state'] == "ONCHAIN")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Onchain init reply")

    bitcoind.generate_block(1)
    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "ONCHAIN")
    assert(event1['new_state'] == "CLOSED")
    assert(event1['cause'] == "unknown")
    assert('message' not in event1)
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "ONCHAIN")
    assert(event2['new_state'] == "CLOSED")
    assert(event2['cause'] == "unknown")
    assert('message' not in event2)


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_channel_state_changed_unilateral(node_factory, bitcoind):
    """ We open, disconnect, force-close a channel and check for notifications.

    The misc_notifications.py plugin logs `channel_state_changed` events.
    """
    opts = {"plugin": os.path.join(os.getcwd(), "tests/plugins/misc_notifications.py"),
            "allow_warning": True,
            'may_reconnect': True}

    l1, l2 = node_factory.line_graph(2, opts=opts)

    l1_id = l1.rpc.getinfo()["id"]
    cid = l1.get_channel_id(l2)
    scid = l1.get_channel_scid(l2)

    # a helper that gives us the next channel_state_changed log entry
    def wait_for_event(node):
        msg = node.daemon.wait_for_log("plugin-misc_notifications.py: channel_state_changed.*new_state.*")
        event = ast.literal_eval(re.findall(".*({.*}).*", msg)[0])
        return event

    event2 = wait_for_event(l2)
    assert(event2['peer_id'] == l1_id)
    assert(event2['channel_id'] == cid)
    assert('short_channel_id' not in event2)
    assert(event2['cause'] == "remote")

    if l2.config('experimental-dual-fund'):
        assert(event2['old_state'] == "DUALOPEND_OPEN_INIT")
        assert(event2['new_state'] == "DUALOPEND_OPEN_COMMIT_READY")
        assert(event2['message'] == "Ready to send our commitment sigs")

        event2 = wait_for_event(l2)
        assert event2['old_state'] == "DUALOPEND_OPEN_COMMIT_READY"
        assert event2['new_state'] == "DUALOPEND_OPEN_COMMITTED"
        assert event2['message'] == "Commitment transaction committed"

        event2 = wait_for_event(l2)
        assert event2['old_state'] == "DUALOPEND_OPEN_COMMITTED"
        assert event2['new_state'] == "DUALOPEND_AWAITING_LOCKIN"
        assert event2['message'] == "Sigs exchanged, waiting for lock-in"
    else:
        assert "unknown" not in event2
        assert(event2['new_state'] == "CHANNELD_AWAITING_LOCKIN")
        assert(event2['message'] == "new channel opened")

    event2 = wait_for_event(l2)
    assert(event2['short_channel_id'] == scid)
    if l2.config('experimental-dual-fund'):
        assert(event2['old_state'] == "DUALOPEND_AWAITING_LOCKIN")
    else:
        assert(event2['old_state'] == "CHANNELD_AWAITING_LOCKIN")
    assert(event2['new_state'] == "CHANNELD_NORMAL")
    assert(event2['cause'] == "remote")
    assert(event2['message'] == "Lockin complete")

    # close channel unilaterally and look for stateful events
    l1.rpc.stop()
    wait_for(lambda: not only_one(l2.rpc.listpeers()['peers'])['connected'])
    l2.rpc.close(scid, 1)  # force close after 1sec timeout

    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "CHANNELD_NORMAL")
    assert(event2['new_state'] == "CHANNELD_SHUTTING_DOWN")
    assert(event2['cause'] == "user")
    assert(event2['message'] == "User or plugin invoked close command")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "CHANNELD_SHUTTING_DOWN")
    assert(event2['new_state'] == "AWAITING_UNILATERAL")
    assert(event2['cause'] == "user")
    assert(event2['message'] == "Forcibly closed by `close` command timeout")

    # restart l1 now, it will reconnect and l2 will send it an error.
    l1.restart()
    wait_for(lambda: len(l1.rpc.listpeers()['peers']) == 1)
    # check 'closer' on l2 while the peer is not yet forgotten
    assert(l2.rpc.listpeerchannels()['channels'][0]['closer'] == 'local')
    if EXPERIMENTAL_DUAL_FUND:
        l1.daemon.wait_for_log(r'Peer has reconnected, state')
        l2.daemon.wait_for_log(r'Telling connectd to send error')

    # l1 will receive error, and go into AWAITING_UNILATERAL
    # FIXME: l2 should re-xmit shutdown, but it doesn't until it's mined :(
    event1 = wait_for_event(l1)
    # Doesn't have closer, since it blames the "protocol"?
    assert 'closer' not in l1.rpc.listpeerchannels()['channels'][0]
    assert(event1['old_state'] == "CHANNELD_NORMAL")
    assert(event1['new_state'] == "AWAITING_UNILATERAL")
    assert(event1['cause'] == "protocol")
    assert(event1['message'] == "channeld: received ERROR channel {}: Forcibly closed by `close` command timeout".format(cid))

    # Almost settle the channel closure
    bitcoind.generate_block(99, wait_for_mempool=1)

    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "AWAITING_UNILATERAL")
    assert(event2['new_state'] == "FUNDING_SPEND_SEEN")
    assert(event2['cause'] == "user")
    assert(event2['message'] == "Onchain funding spend")
    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "FUNDING_SPEND_SEEN")
    assert(event2['new_state'] == "ONCHAIN")
    assert(event2['cause'] == "user")
    assert(event2['message'] == "Onchain init reply")

    # Check 'closer' on l1 while the peer is not yet forgotten
    event1 = wait_for_event(l1)
    assert(l1.rpc.listpeerchannels()['channels'][0]['closer'] == 'remote')

    assert(event1['old_state'] == "AWAITING_UNILATERAL")
    assert(event1['new_state'] == "FUNDING_SPEND_SEEN")
    assert(event1['cause'] == "onchain")
    assert(event1['message'] == "Onchain funding spend")

    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "FUNDING_SPEND_SEEN")
    assert(event1['new_state'] == "ONCHAIN")
    assert(event1['cause'] == "onchain")
    assert(event1['message'] == "Onchain init reply")

    bitcoind.generate_block(1)
    event1 = wait_for_event(l1)
    assert(event1['old_state'] == "ONCHAIN")
    assert(event1['new_state'] == "CLOSED")
    assert(event1['cause'] == "unknown")
    assert('message' not in event1)

    event2 = wait_for_event(l2)
    assert(event2['old_state'] == "ONCHAIN")
    assert(event2['new_state'] == "CLOSED")
    assert(event2['cause'] == "unknown")
    assert('message' not in event2)


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_channel_state_change_history(node_factory, bitcoind):
    """ We open and close a channel and check for state_canges entries.

    """
    l1, l2 = node_factory.line_graph(2)
    scid = l1.get_channel_scid(l2)
    l1.rpc.close(scid)

    history = l1.rpc.listpeerchannels()['channels'][0]['state_changes']
    if l1.config('experimental-dual-fund'):
        assert(history[0]['cause'] == "user")
        assert(history[0]['old_state'] == "DUALOPEND_OPEN_COMMITTED")
        assert(history[0]['new_state'] == "DUALOPEND_AWAITING_LOCKIN")
        assert(history[1]['cause'] == "user")
        assert(history[1]['old_state'] == "DUALOPEND_AWAITING_LOCKIN")
        assert(history[1]['new_state'] == "CHANNELD_NORMAL")
        assert(history[2]['cause'] == "user")
        assert(history[2]['new_state'] == "CHANNELD_SHUTTING_DOWN")
        assert(history[3]['cause'] == "user")
        assert(history[3]['new_state'] == "CLOSINGD_SIGEXCHANGE")
        assert(history[4]['cause'] == "user")
        assert(history[4]['new_state'] == "CLOSINGD_COMPLETE")
        assert(history[4]['message'] == "Closing complete")
    else:
        assert(history[0]['cause'] == "user")
        assert(history[0]['old_state'] == "CHANNELD_AWAITING_LOCKIN")
        assert(history[0]['new_state'] == "CHANNELD_NORMAL")
        assert(history[1]['cause'] == "user")
        assert(history[1]['new_state'] == "CHANNELD_SHUTTING_DOWN")
        assert(history[2]['cause'] == "user")
        assert(history[2]['new_state'] == "CLOSINGD_SIGEXCHANGE")
        assert(history[3]['cause'] == "user")
        assert(history[3]['new_state'] == "CLOSINGD_COMPLETE")
        assert(history[3]['message'] == "Closing complete")


def test_htlc_accepted_hook_fail(node_factory):
    """Send payments from l1 to l2, but l2 just declines everything.

    l2 is configured with a plugin that'll hook into htlc_accepted and
    always return failures. The same should also work for forwarded
    htlcs in the second half.

    """
    l1, l2, l3 = node_factory.line_graph(3, opts=[
        {},
        {'dev-onion-reply-length': 1111,
         'plugin': os.path.join(os.getcwd(), 'tests/plugins/fail_htlcs.py')},
        {}
    ], wait_for_announce=True)

    # This must fail
    inv = l2.rpc.invoice(1000, "lbl", "desc")
    phash = inv['payment_hash']
    route = l1.single_route(l2.info['id'], 1000)

    # Here shouldn't use `pay` command because l2 rejects with WIRE_TEMPORARY_NODE_FAILURE,
    # then it will be excluded when l1 try another pay attempt.
    # Note if the destination is excluded, the route result is undefined.
    l1.rpc.sendpay(route, phash, payment_secret=inv['payment_secret'])
    with pytest.raises(RpcError) as excinfo:
        l1.rpc.waitsendpay(phash)
    assert excinfo.value.error['data']['failcode'] == 0x2002
    assert excinfo.value.error['data']['erring_index'] == 1

    # And the invoice must still be unpaid
    inv = l2.rpc.listinvoices("lbl")['invoices']
    assert len(inv) == 1 and inv[0]['status'] == 'unpaid'

    # Now try with forwarded HTLCs: l2 should still fail them
    # This must fail
    inv = l3.rpc.invoice(1000, "lbl", "desc")['bolt11']
    with pytest.raises(RpcError, match=r"We got a weird error \(temporary_node_failure\) for the invoice's route hint"):
        l1.rpc.xpay(inv)

    # And the invoice must still be unpaid
    inv = l3.rpc.listinvoices("lbl")['invoices']
    assert len(inv) == 1 and inv[0]['status'] == 'unpaid'


def test_htlc_accepted_hook_resolve(node_factory):
    """l3 creates an invoice, l2 knows the preimage and will shortcircuit.
    """
    def setup(plugin):
        @plugin.hook("htlc_accepted")
        def on_htlc_accepted(onion, htlc, plugin, **kwargs):
            return {"result": "resolve", "payment_key": "00" * 32}

    l1 = node_factory.get_node()
    l2 = node_factory.get_node(inline_plugin=setup)
    l3 = node_factory.get_node()
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)

    inv = l3.rpc.invoice(amount_msat=1000, label="lbl", description="desc", preimage="00" * 32)['bolt11']
    l1.rpc.xpay(inv)

    # And the invoice must still be unpaid
    inv = l3.rpc.listinvoices("lbl")['invoices']
    assert len(inv) == 1 and inv[0]['status'] == 'unpaid'


def test_htlc_accepted_hook_direct_restart(node_factory, executor):
    """l2 restarts while it is pondering what to do with an HTLC.
    """
    l1, l2 = node_factory.line_graph(2, opts=[
        {'may_reconnect': True},
        {'may_reconnect': True,
         'plugin': os.path.join(os.getcwd(), 'tests/plugins/hold_htlcs.py')}
    ])

    i1 = l2.rpc.invoice(amount_msat=1000, label="direct", description="desc")['bolt11']
    f1 = executor.submit(l1.rpc.xpay, i1)

    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 10 seconds')

    # Check that the status mentions the HTLC being held
    l2.rpc.listpeers()
    channel = only_one(l2.rpc.listpeerchannels()['channels'])
    htlc_status = channel['htlcs'][0].get('status', None)
    assert htlc_status == "Waiting for the htlc_accepted hook of plugin hold_htlcs.py"

    needle = l2.daemon.logsearch_start
    l2.restart()

    # Now it should try again, *after* initializing.
    # This may be before "Server started with public key" swallowed by restart()
    l2.daemon.logsearch_start = needle + 1
    l2.daemon.wait_for_log(r'hold_htlcs.py initializing')
    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 10 seconds')
    f1.result()


def test_htlc_accepted_hook_restart_during_shutdown(node_factory, executor):
    """Replay a held HTLC after its channel entered shutdown."""
    l1, l2 = node_factory.line_graph(2, opts=[
        {'may_reconnect': True},
        {'may_reconnect': True,
         'plugin': os.path.join(os.getcwd(), 'tests/plugins/hold_htlcs.py'),
         'hold-time': 60}
    ])

    inv = l2.rpc.invoice(amount_msat=1000,
                         label="shutdown",
                         description="desc")['bolt11']
    payment = executor.submit(l1.rpc.xpay, inv)

    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 60 seconds')

    # Have the peer start a cooperative close while the hook is pending.
    close = executor.submit(l1.rpc.close, l2.info['id'], 0)
    l2.daemon.wait_for_log(
        r'State changed from CHANNELD_NORMAL to CHANNELD_SHUTTING_DOWN')

    needle = l2.daemon.logsearch_start
    l2.stop()
    l2.daemon.opts['hold-time'] = 1
    l2.start()

    # The committed HTLC predates shutdown, so replay it through the hook.
    l2.daemon.logsearch_start = needle + 1
    l2.daemon.wait_for_log(r'hold_htlcs.py initializing')
    l2.daemon.wait_for_log(r'Replaying old unprocessed HTLC #')
    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 1 seconds')

    payment.result()
    assert close.result()['type'] == 'mutual'
    assert only_one(l2.rpc.listinvoices("shutdown")['invoices'])['status'] == 'paid'


def test_htlc_accepted_hook_restart_after_force_close(node_factory, bitcoind,
                                                      executor):
    """Replay a held HTLC after its peer force-closed the channel."""
    l1, l2 = node_factory.line_graph(2, opts=[
        {'may_reconnect': True},
        {'may_reconnect': True,
         'plugin': os.path.join(os.getcwd(), 'tests/plugins/hold_htlcs.py'),
         'hold-time': 60}
    ])

    inv = l2.rpc.invoice(amount_msat=100000000,
                         label="force-close",
                         description="desc")['bolt11']
    payment = executor.submit(l1.rpc.xpay, inv)

    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 60 seconds')

    # The payer force-closes while the recipient's hook is still pending.
    # `close` resolves before the commitment tx reaches the mempool, so
    # wait for it before mining or the block will miss it.
    close = l1.rpc.close(l2.info['id'], 1)
    assert close['type'] == 'unilateral'
    bitcoind.generate_block(1, wait_for_mempool=only_one(close['txids']))
    l2.daemon.wait_for_log(r' to ONCHAIN')

    needle = l2.daemon.logsearch_start
    l2.stop()
    l2.daemon.opts['hold-time'] = 1
    l2.start()

    # Replay the HTLC and give its preimage to the restarted onchaind.
    l2.daemon.logsearch_start = needle + 1
    l2.daemon.wait_for_log(r'hold_htlcs.py initializing')
    l2.daemon.wait_for_log(r'Replaying old unprocessed HTLC #')
    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 1 seconds')

    _, txid, blocks = l2.wait_for_onchaind_tx(
        'THEIR_HTLC_FULFILL_TO_US',
        'THEIR_UNILATERAL/THEIR_HTLC')
    assert blocks == 0

    bitcoind.generate_block(1, wait_for_mempool=txid)
    payment.result()
    assert only_one(l2.rpc.listinvoices("force-close")['invoices'])['status'] == 'paid'


def test_htlc_accepted_hook_direct_restart_blinded(node_factory, executor):
    """l2 restarts while it is pondering what to do with a blinded HTLC."""
    l1, l2 = node_factory.line_graph(2, opts=[
        {'may_reconnect': True},
        {'may_reconnect': True,
         'dev-allow-localhost': None,
         'plugin': os.path.join(os.getcwd(), 'tests/plugins/hold_htlcs.py')}
    ], wait_for_announce=True)

    blockheight = l1.rpc.getinfo()['blockheight']
    offer = l2.rpc.offer('any')
    inv = l1.rpc.fetchinvoice(offer['bolt12'], '1000msat')
    decoded = l1.rpc.decode(inv['invoice'])
    assert len(decoded['invoice_paths']) == 1
    assert decoded['invoice_paths'][0]['first_node_id'] == l2.info['id']

    path_key = decoded['invoice_paths'][0]['first_path_key']
    path = decoded['invoice_paths'][0]['path']
    assert len(path) == 1

    final_tlvs = TlvPayload()
    final_tlvs.add_field(2, tu64_encode(1000))
    final_tlvs.add_field(4, tu64_encode(blockheight + 18))
    final_tlvs.add_field(10, bytes.fromhex(path[0]['encrypted_recipient_data']))
    final_tlvs.add_field(12, bytes.fromhex(path_key))
    final_tlvs.add_field(18, tu64_encode(1000))

    hops = [{'pubkey': l1.info['id'],
             'payload': serialize_payload_tlv(1000, 18 + 6,
                                              first_scid(l1, l2),
                                              blockheight).hex()},
            {'pubkey': l2.info['id'],
             'payload': final_tlvs.to_bytes().hex()}]
    onion = l1.rpc.createonion(hops=hops,
                               assocdata=decoded['invoice_payment_hash'])

    f1 = executor.submit(l1.rpc.injectpaymentonion,
                         onion=onion['onion'],
                         payment_hash=decoded['invoice_payment_hash'],
                         amount_msat=1000,
                         cltv_expiry=blockheight + 18 + 6,
                         partid=1,
                         groupid=0,
                         invstring=inv['invoice'])

    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 10 seconds')

    # Check that the status mentions the HTLC being held.
    l2.rpc.listpeers()
    channel = only_one(l2.rpc.listpeerchannels()['channels'])
    htlc_status = channel['htlcs'][0].get('status', None)
    assert htlc_status == "Waiting for the htlc_accepted hook of plugin hold_htlcs.py"

    needle = l2.daemon.logsearch_start
    l2.restart()

    # The replayed HTLC should be reprocessed after startup and plugin init.
    l2.daemon.logsearch_start = needle + 1
    l2.daemon.wait_for_log(r'hold_htlcs.py initializing')
    l2.daemon.wait_for_log(r'Replaying old unprocessed HTLC #')
    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 10 seconds')

    ret = f1.result()
    assert sha256(bytes.fromhex(ret['payment_preimage'])).hexdigest() == decoded['invoice_payment_hash']

    label = f"{decoded['offer_id']}-{decoded['invreq_payer_id']}-0"
    assert only_one(l2.rpc.listinvoices(label)['invoices'])['status'] == 'paid'


def test_htlc_accepted_hook_forward_restart(node_factory, executor):
    """l2 restarts while it is pondering what to do with an HTLC.
    """
    l1, l2, l3 = node_factory.line_graph(3, opts=[
        {'may_reconnect': True},
        {'may_reconnect': True,
         'plugin': os.path.join(os.getcwd(), 'tests/plugins/hold_htlcs.py')},
        {'may_reconnect': True},
    ], wait_for_announce=True)

    i1 = l3.rpc.invoice(amount_msat=1000, label="direct", description="desc")['bolt11']
    f1 = executor.submit(l1.rpc.xpay, i1)

    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 10 seconds')

    needle = l2.daemon.logsearch_start
    l2.restart()

    # Now it should try again, *after* initializing.
    # This may be before "Server started with public key" swallowed by restart()
    l2.daemon.logsearch_start = needle + 1
    l2.daemon.wait_for_log(r'hold_htlcs.py initializing')
    l2.daemon.wait_for_log(r'Holding onto an incoming htlc for 10 seconds')

    # Grab the file where the plugin wrote the onion and read it in for some
    # additional checks
    logline = l2.daemon.wait_for_log(r'Onion written to')
    fname = re.search(r'Onion written to (.*\.json)', logline).group(1)
    with open(fname) as f:
        onion = json.load(f)
    assert onion['type'] == 'tlv'
    assert re.match(r'^11020203e80401..0608................$', onion['payload'])
    assert len(onion['shared_secret']) == 64
    assert onion['forward_msat'] == Millisatoshi(1000)
    assert len(onion['next_onion']) == 2 * (1300 + 32 + 33 + 1)

    f1.result()


def test_warning_notification(node_factory):
    """ test 'warning' notifications
    """
    def setup(plugin):
        @plugin.init()
        def init(configuration, options, plugin):
            plugin.log("initialized")

        @plugin.subscribe("warning")
        def notify_warning(plugin, warning, **kwargs):
            plugin.log("Received warning")
            plugin.log("level: {}".format(warning['level']))
            plugin.log("time: {}".format(warning['time']))
            plugin.log("source: {}".format(warning['source']))
            plugin.log("log: {}".format(warning['log']))

        @plugin.method("pretendbad")
        def pretend_bad(event, level, plugin):
            """Log an specified level entry.
            And in plugin, we use 'warn'/'error' instead of
            'unusual'/'broken'
            """
            plugin.log("{}".format(event), level)

    l1 = node_factory.get_node(inline_plugin=setup, broken_log=r'Test warning notification\(for broken event\)|LINE[12]')

    # 1. test 'warn' level
    event = "Test warning notification(for unusual event)"
    l1.rpc.call('pretendbad', {'event': event, 'level': 'warn'})

    # ensure an unusual log_entry was produced by 'pretendunusual' method
    l1.daemon.wait_for_log('plugin-inline-plugin.py: Test warning notification\\(for unusual event\\)')

    # now wait for notification
    l1.daemon.wait_for_log('plugin-inline-plugin.py: Received warning')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: level: warn')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: time: *')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: source: plugin-inline-plugin.py')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: log: Test warning notification\\(for unusual event\\)')

    # 2. test 'error' level, steps like above
    event = "Test warning notification(for broken event)"
    l1.rpc.call('pretendbad', {'event': event, 'level': 'error'})
    l1.daemon.wait_for_log(r'\*\*BROKEN\*\* plugin-inline-plugin.py: Test warning notification\(for broken event\)')

    l1.daemon.wait_for_log('plugin-inline-plugin.py: Received warning')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: level: error')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: time: *')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: source: plugin-inline-plugin.py')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: log: Test warning notification\\(for broken event\\)')

    # Test linesplitting while we're here
    l1.rpc.call('pretendbad', {'event': 'LINE1\nLINE2', 'level': 'error'})
    l1.daemon.wait_for_log(r'\*\*BROKEN\*\* plugin-inline-plugin.py: LINE1')
    l1.daemon.wait_for_log(r'\*\*BROKEN\*\* plugin-inline-plugin.py: LINE2')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: Received warning')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: log: LINE1')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: Received warning')
    l1.daemon.wait_for_log('plugin-inline-plugin.py: log: LINE2')


def test_invoice_payment_notification(node_factory):
    """
    Test the 'invoice_payment' notification
    """
    opts = [{}, {"plugin": os.path.join(os.getcwd(), "contrib/plugins/helloworld.py")}]
    l1, l2 = node_factory.line_graph(2, opts=opts)

    msats = 12345
    preimage = '1' * 64
    label = "a_descriptive_label"
    inv1 = l2.rpc.invoice(msats, label, 'description', preimage=preimage)
    l1.rpc.xpay(inv1['bolt11'])

    l2.daemon.wait_for_log(r"Received invoice_payment event for label {},"
                           " preimage {}, and amount of {}"
                           .format(label, preimage, msats))


def test_invoice_creation_notification(node_factory):
    """
    Test the 'invoice_creation' notification
    """
    opts = [{}, {"plugin": os.path.join(os.getcwd(), "contrib/plugins/helloworld.py")}]
    l1, l2 = node_factory.line_graph(2, opts=opts)

    msats = 12345
    preimage = '1' * 64
    label = "a_descriptive_label"
    l2.rpc.invoice(msats, label, 'description', preimage=preimage)

    l2.daemon.wait_for_log(r"Received invoice_creation event for label {},"
                           " preimage {}, and amount of {}"
                           .format(label, preimage, msats))


def test_channel_opened_notification(node_factory):
    """
    Test the 'channel_opened' notification sent at channel funding success.
    """
    opts = [{}, {"plugin": os.path.join(os.getcwd(), "tests/plugins/misc_notifications.py")}]
    amount = 10**6
    l1, l2 = node_factory.line_graph(2, fundchannel=True, fundamount=amount,
                                     opts=opts)

    # Might have already passed, so reset start.
    l2.daemon.logsearch_start = 0
    l2.daemon.wait_for_log(r"A channel was opened to us by {}, "
                           "with an amount of {}*"
                           .format(l1.info["id"], amount))


def test_forward_event_notification(node_factory, bitcoind, executor):
    """ test 'forward_event' notifications
    """
    amount = 10**8
    disconnects = ['-WIRE_UPDATE_FAIL_HTLC', 'permfail']
    plugin = os.path.join(
        os.path.dirname(__file__),
        'plugins',
        'forward_payment_status.py'
    )
    l1, l2, l3, l4, l5 = node_factory.get_nodes(5, opts=[
        {},
        {'plugin': plugin},
        {},
        {},
        {'disconnect': disconnects}])

    l1.openchannel(l2, confirm=False, wait_for_announce=False)
    l2.openchannel(l3, confirm=False, wait_for_announce=False)
    l2.openchannel(l4, confirm=False, wait_for_announce=False)
    l2.openchannel(l5, confirm=False, wait_for_announce=False)

    # Generate 5, then make sure everyone is up to date before
    # last one, otherwise they might think it's in the future!
    bitcoind.generate_block(5)
    sync_blockheight(bitcoind, [l1, l2, l3, l4, l5])
    bitcoind.generate_block(1)

    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 8)

    inv = l3.rpc.invoice(amount, "first", "desc")
    payment_hash13 = inv['payment_hash']
    route = l1.single_route(l3.info['id'], amount)

    # status: offered -> settled
    l1.rpc.sendpay(route, payment_hash13, payment_secret=inv['payment_secret'])
    l1.rpc.waitsendpay(payment_hash13)

    # status: offered -> failed
    route = l1.single_route(l4.info['id'], amount)
    payment_hash14 = "f" * 64
    with pytest.raises(RpcError):
        l1.rpc.sendpay(route, payment_hash14, payment_secret="f" * 64)
        l1.rpc.waitsendpay(payment_hash14)

    # status: offered -> local_failed
    inv = l5.rpc.invoice(amount, 'onchain_timeout', 'desc')
    payment_hash15 = inv['payment_hash']
    fee = amount * 10 // 1000000 + 1
    c12 = l1.get_channel_scid(l2)
    c25 = l2.get_channel_scid(l5)
    route = [{'amount_msat': amount + fee - 1,
              'id': l2.info['id'],
              'delay': 12,
              'channel': c12},
             {'amount_msat': amount - 1,
              'id': l5.info['id'],
              'delay': 5,
              'channel': c25}]

    executor.submit(l1.rpc.sendpay, route, payment_hash15, payment_secret=inv['payment_secret'])

    l5.daemon.wait_for_log('permfail')
    l5.wait_for_channel_onchain(l2.info['id'])
    l2.bitcoin.generate_block(1)
    l2.daemon.wait_for_log(' to ONCHAIN')
    l5.daemon.wait_for_log(' to ONCHAIN')

    _, txid, blocks = l2.wait_for_onchaind_tx('OUR_HTLC_TIMEOUT_TO_US',
                                              'THEIR_UNILATERAL/OUR_HTLC')
    assert blocks == 5
    bitcoind.generate_block(5)

    # Could be RBF!
    l2.mine_txid_or_rbf(txid)
    l2.daemon.wait_for_log('Resolved THEIR_UNILATERAL/OUR_HTLC by our proposal OUR_HTLC_TIMEOUT_TO_US')
    l5.daemon.wait_for_log('Ignoring output.*: OUR_UNILATERAL/THEIR_HTLC')

    bitcoind.generate_block(100)
    sync_blockheight(bitcoind, [l2])

    stats = l2.rpc.listforwards()['forwards']
    assert len(stats) == 3
    plugin_stats = l2.rpc.call('listforwards_plugin')['forwards']
    assert len(plugin_stats) == 6

    # We don't have payment_hash in listforwards any more. We also don't have
    # preimage in listforwards
    for p in plugin_stats:
        del p['payment_hash']
        if p.get('preimage') is not None:
            del p['preimage']

    # use stats to build what we expect went to plugin.
    expect = stats[0].copy()
    # First event won't have conclusion.
    del expect['resolved_time']
    del expect['out_htlc_id']
    del expect['updated_index']
    expect['status'] = 'offered'
    assert plugin_stats[0] == expect
    expect = stats[0].copy()
    del expect['out_htlc_id']
    # We don't bother populating created_index for updates.
    del expect['created_index']
    assert plugin_stats[1] == expect

    expect = stats[1].copy()
    del expect['resolved_time']
    del expect['out_htlc_id']
    del expect['updated_index']
    expect['status'] = 'offered'
    assert plugin_stats[2] == expect
    expect = stats[1].copy()
    del expect['out_htlc_id']
    # We don't bother populating created_index for updates.
    del expect['created_index']
    assert plugin_stats[3] == expect

    expect = stats[2].copy()
    del expect['failcode']
    del expect['failreason']
    del expect['failure_reason']
    del expect['out_htlc_id']
    del expect['updated_index']
    expect['status'] = 'offered'
    assert plugin_stats[4] == expect
    expect = stats[2].copy()
    del expect['out_htlc_id']
    # We don't bother populating created_index for updates.
    del expect['created_index']
    assert plugin_stats[5] == expect


def test_sendpay_notifications(node_factory, bitcoind):
    """ test 'sendpay_success' and 'sendpay_failure' notifications
    """
    def setup(plugin):
        @plugin.init()
        def init(configuration, options, plugin):
            plugin.success_list = []
            plugin.failure_list = []

        @plugin.subscribe("sendpay_success")
        def notify_sendpay_success(plugin, sendpay_success):
            plugin.log("Received a sendpay_success: id={}, payment_hash={}".format(sendpay_success['id'], sendpay_success['payment_hash']))
            plugin.success_list.append(sendpay_success)

        @plugin.subscribe("sendpay_failure")
        def notify_sendpay_failure(plugin, sendpay_failure):
            plugin.log("Received a sendpay_failure: id={}, payment_hash={}".format(sendpay_failure['data']['id'],
                       sendpay_failure['data']['payment_hash']))
            plugin.failure_list.append(sendpay_failure)

        @plugin.method('listsendpays_plugin')
        def record_lookup(plugin):
            return {'sendpay_success': plugin.success_list,
                    'sendpay_failure': plugin.failure_list}

    amount = 10**8
    l1 = node_factory.get_node(inline_plugin=setup)
    l2 = node_factory.get_node()
    l3 = node_factory.get_node(may_reconnect=False)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    chanid23 = l2.get_channel_scid(l3)

    inv1 = l3.rpc.invoice(amount, "first", "desc")
    payment_hash1 = inv1['payment_hash']
    inv2 = l3.rpc.invoice(amount, "second", "desc")
    payment_hash2 = inv2['payment_hash']
    route = l1.single_route(l3.info['id'], amount)

    l1.rpc.sendpay(route, payment_hash1, payment_secret=inv1['payment_secret'])
    response1 = l1.rpc.waitsendpay(payment_hash1)

    l2.rpc.close(chanid23, 1)

    l1.rpc.sendpay(route, payment_hash2, payment_secret=inv2['payment_secret'])
    with pytest.raises(RpcError) as err:
        l1.rpc.waitsendpay(payment_hash2)

    results = l1.rpc.call('listsendpays_plugin')
    assert len(results['sendpay_success']) == 1
    assert len(results['sendpay_failure']) == 1

    assert results['sendpay_success'][0] == response1
    assert results['sendpay_failure'][0] == err.value.error


def test_sendpay_notifications_nowaiter(node_factory):
    def setup(plugin):
        @plugin.init()
        def init(configuration, options, plugin):
            plugin.success_list = []
            plugin.failure_list = []

        @plugin.subscribe("sendpay_success")
        def notify_sendpay_success(plugin, sendpay_success):
            plugin.log("Received a sendpay_success: id={}, payment_hash={}".format(sendpay_success['id'], sendpay_success['payment_hash']))
            plugin.success_list.append(sendpay_success)

        @plugin.subscribe("sendpay_failure")
        def notify_sendpay_failure(plugin, sendpay_failure):
            plugin.log("Received a sendpay_failure: id={}, payment_hash={}".format(sendpay_failure['data']['id'],
                       sendpay_failure['data']['payment_hash']))
            plugin.failure_list.append(sendpay_failure)

        @plugin.method('listsendpays_plugin')
        def record_lookup(plugin):
            return {'sendpay_success': plugin.success_list,
                    'sendpay_failure': plugin.failure_list}

    l1 = node_factory.get_node(inline_plugin=setup)
    l2 = node_factory.get_node()
    l3 = node_factory.get_node(may_reconnect=False)
    node_factory.join_nodes([l1, l2, l3], wait_for_announce=True)
    chanid23 = l2.get_channel_scid(l3)
    amount = 10**8

    inv1 = l3.rpc.invoice(amount, "first", "desc")
    payment_hash1 = inv1['payment_hash']
    inv2 = l3.rpc.invoice(amount, "second", "desc")
    payment_hash2 = inv2['payment_hash']
    route = l1.single_route(l3.info['id'], amount)

    l1.rpc.sendpay(route, payment_hash1, payment_secret=inv1['payment_secret'])
    l1.daemon.wait_for_log(r'Received a sendpay_success')

    l2.rpc.close(chanid23, 1)

    l1.rpc.sendpay(route, payment_hash2, payment_secret=inv2['payment_secret'])
    l1.daemon.wait_for_log(r'Received a sendpay_failure')

    results = l1.rpc.call('listsendpays_plugin')
    assert len(results['sendpay_success']) == 1
    assert len(results['sendpay_failure']) == 1


def test_sendpay_failure_status(node_factory, executor):
    """sendpay_failure and an already-waiting waitsendpay must report the
    final failed state, same as a waitsendpay issued afterwards (#7561)."""

    def setup(plugin):
        @plugin.init()
        def init(configuration, options, plugin):
            plugin.failure_list = []

        @plugin.subscribe("sendpay_failure")
        def notify_sendpay_failure(plugin, sendpay_failure, **kwargs):
            plugin.failure_list.append(sendpay_failure)

        @plugin.method("listsendpays_plugin")
        def record_lookup(plugin):
            return {"sendpay_failure": plugin.failure_list}

    def hold_setup(plugin):
        @plugin.init()
        def init(configuration, options, plugin):
            plugin.held = None

        @plugin.async_hook("htlc_accepted")
        def on_htlc_accepted(htlc, request, plugin, **kwargs):
            plugin.held = request

        @plugin.method("failhtlc")
        def failhtlc(plugin):
            plugin.held.set_result({"result": "fail", "failure_message": "2002"})
            return {}

    l1 = node_factory.get_node(inline_plugin=setup)
    l2 = node_factory.get_node(inline_plugin=hold_setup)
    node_factory.join_nodes([l1, l2])

    inv = l2.rpc.invoice(10000, "test_sendpay_failure_status", "desc")
    route = l1.single_route(l2.info["id"], 10000)
    l1.rpc.sendpay(route, inv["payment_hash"], payment_secret=inv["payment_secret"])
    l2.daemon.wait_for_log("Calling htlc_accepted hook")

    # Make sure the waiter is registered before the HTLC fails.
    fut = executor.submit(l1.rpc.waitsendpay, inv["payment_hash"])
    l1.daemon.wait_for_log(r"Payment part 0/0/\d+ status 0")
    l2.rpc.failhtlc()

    with pytest.raises(RpcError, match="WIRE_TEMPORARY_NODE_FAILURE") as waiting:
        fut.result(TIMEOUT)
    with pytest.raises(RpcError, match="WIRE_TEMPORARY_NODE_FAILURE") as after:
        l1.rpc.waitsendpay(inv["payment_hash"])

    notification = only_one(l1.rpc.call("listsendpays_plugin")["sendpay_failure"])
    for err in (notification, waiting.value.error, after.value.error):
        assert err["data"]["status"] == "failed"
        assert "completed_at" in err["data"]
        assert "updated_index" in err["data"]
    assert notification["data"] == after.value.error["data"]
    assert waiting.value.error["data"] == after.value.error["data"]


def test_inline_plugin_wait_for_log_no_selfmatch(node_factory):
    """On inline-plugin nodes the test process's logging is forwarded into
    the node's log.  wait_for_log()'s own 'Waiting for [pattern]'
    announcement embeds the pattern, so with test logging at DEBUG it used
    to land in the scanned log and match itself, reducing the wait to a
    no-op (#9343).  A pattern that never appears must genuinely time out.
    """
    def setup(plugin):
        @plugin.method('inline_ping')
        def inline_ping(plugin):
            logging.info("AUTHOR_LOG_MARKER_9343")
            return {'pong': True}

    l1 = node_factory.get_node(inline_plugin=setup)

    root = logging.getLogger()
    old_level = root.level
    root.setLevel(logging.DEBUG)
    try:
        # The plugin author's own logging must still be forwarded...
        assert l1.rpc.call('inline_ping') == {'pong': True}
        l1.daemon.wait_for_log('AUTHOR_LOG_MARKER_9343')
        # ...but pyln's internal announcements must not be, so a pattern
        # that never appears genuinely times out instead of matching the
        # forwarded 'Waiting for [pattern]' line.
        with pytest.raises(TimeoutError):
            l1.daemon.wait_for_log('SELFMATCH_SENTINEL_NEVER_LOGGED',
                                   timeout=5)
    finally:
        root.setLevel(old_level)


def test_rpc_command_hook(node_factory):
    """Test the `rpc_command` hook chain"""
    plugin = [
        os.path.join(os.getcwd(), "tests/plugins/rpc_command_1.py"),
        os.path.join(os.getcwd(), "tests/plugins/rpc_command_2.py")
    ]
    l1 = node_factory.get_node(options={"plugin": plugin})

    # rpc_command_2 plugin restricts using "sendpay"
    with pytest.raises(RpcError, match=r"rpc_command_2 cannot do this"):
        l1.rpc.call("sendpay")

    # Both plugins will replace calls made for the "invoice" command
    # The first will win, for the second a warning should be logged
    invoice = l1.rpc.invoice(10**6, "test_side", "test_input")
    decoded = l1.rpc.decode(invoice["bolt11"])
    assert decoded["description"] == "rpc_command_1 modified this description"
    l1.daemon.wait_for_log("rpc_command hook 'invoice' already modified, ignoring.")

    # Disable schema checking here!
    schemas = l1.rpc.jsonschemas
    l1.rpc.jsonschemas = {}
    # rpc_command_1 plugin sends a custom response to "listfunds"
    funds = l1.rpc.listfunds()
    assert funds[0] == "Custom rpc_command_1 result"

    # Test command redirection to a plugin
    l1.rpc.call('help', ['developer'])

    # Check the 'already modified' warning is not logged on just 'continue'
    assert not l1.daemon.is_in_log("rpc_command hook 'listfunds' already modified, ignoring.")

    # Tests removing a chained hook in random order.
    # Note: This will get flaky by design if theres a problem.
    if bool(random.getrandbits(1)):
        l1.rpc.plugin_stop('rpc_command_2.py')
        l1.rpc.plugin_stop('rpc_command_1.py')
    else:
        l1.rpc.plugin_stop('rpc_command_1.py')
        l1.rpc.plugin_stop('rpc_command_2.py')

    l1.rpc.jsonschemas = schemas


def test_libplugin(node_factory):
    """Sanity checks for plugins made with libplugin"""
    plugin = os.path.join(os.getcwd(), "tests/plugins/test_libplugin")
    l1 = node_factory.get_node(options={"plugin": plugin,
                                        'allow-deprecated-apis': False,
                                        'log-level': 'io'},
                               broken_log='plugin-test_libplugin: Datastore gave nonstring result')

    # Test startup
    assert l1.daemon.is_in_log("test_libplugin initialised!")
    assert l1.daemon.is_in_log("String name from datastore:.*token has no index 0")
    assert l1.daemon.is_in_log("Hex name from datastore:.*token has no index 0")

    # This will look on datastore for default, won't find it.
    assert l1.rpc.call("helloworld") == {"hello": "NOT FOUND"}
    l1.daemon.wait_for_log("get_ds_bin_done: NOT FOUND")

    # Check dynamic!
    assert l1.rpc.listconfigs('dynamicopt')['configs']['dynamicopt']['value_int'] == 7

    with pytest.raises(RpcError) as err:
        l1.rpc.setconfig('dynamicopt', 4)
    assert err.value.error['message'] == 'I don\'t like \\"even\\" numbers (valid JSON? Try {})!'

    with pytest.raises(RpcError) as err:
        l1.rpc.check(command_to_check='setconfig', config='dynamicopt', val=4)
    assert err.value.error['message'] == 'I don\'t like \\"even\\" numbers (valid JSON? Try {})!'

    l1.rpc.check(command_to_check='setconfig', config='dynamicopt', val=9)

    # Unchanged!
    assert l1.rpc.listconfigs('dynamicopt')['configs']['dynamicopt']['value_int'] == 7

    l1.rpc.setconfig('dynamicopt', 9)
    conf = l1.rpc.listconfigs('dynamicopt')['configs']['dynamicopt']
    assert conf['value_int'] == 9
    assert conf['plugin'] == plugin
    assert conf['dynamic'] is True

    # Test dynamic startup
    l1.rpc.plugin_stop(plugin)
    # Non-string datastore value:
    l1.rpc.datastore(["test_libplugin", "name"], hex="00010203")
    l1.rpc.plugin_start(plugin)
    l1.rpc.check("helloworld")

    myname = os.path.splitext(os.path.basename(sys.argv[0]))[0]

    # getmanifest assumes everyone handles string-based JSON ids:
    l1.daemon.wait_for_log(r'test_libplugin: [-A-Za-z0-9:#]*/cln:getmanifest#[0-9]*\[OUT\]')

    l1.daemon.wait_for_log("String name from datastore:.*object does not have member string")
    l1.daemon.wait_for_log("Hex name from datastore: 00010203")

    # Test commands
    assert l1.rpc.call("helloworld") == {"hello": "NOT FOUND"}
    l1.daemon.wait_for_log(r'listpeers gave 3 tokens: {"peers":\[\]}')
    l1.daemon.wait_for_log("get_ds_bin_done: 00010203")
    l1.daemon.wait_for_log("BROKEN.* Datastore gave nonstring result.*00010203")
    assert l1.rpc.call("helloworld", {"name": "test"}) == {"hello": "test"}
    l1.stop()
    l1.daemon.opts["plugin"] = plugin
    l1.daemon.opts["somearg"] = "test_opt"
    l1.start()
    assert l1.daemon.is_in_log("somearg = test_opt")
    l1.rpc.datastore(["test_libplugin", "name"], "foobar", mode="must-replace")

    assert l1.rpc.call("helloworld") == {"hello": "foobar"}
    l1.daemon.wait_for_log("get_ds_bin_done: 666f6f626172")

    # But param takes over!
    assert l1.rpc.call("helloworld", {"name": "test"}) == {"hello": "test"}

    # Test hooks and notifications (add plugin, so we can test hook id)
    l2 = node_factory.get_node(options={"plugin": plugin, 'log-level': 'io'})
    l2.connect(l1)
    l2.daemon.wait_for_log(r': {}:connect#[0-9]*/cln:peer_connected#[0-9]*\[OUT\]'.format(myname))

    l1.daemon.wait_for_log("{} peer_connected".format(l2.info["id"]))
    l1.daemon.wait_for_log("{} connected".format(l2.info["id"]))

    # Test RPC calls FIXME: test concurrent ones ?
    assert l1.rpc.call("testrpc") == l1.rpc.getinfo()

    # Make sure deprecated options nor commands are mentioned.
    with pytest.raises(RpcError, match=r'Command "testrpc-deprecated" is deprecated'):
        l1.rpc.call('testrpc-deprecated')

    assert not any([h['command'] == 'testrpc-deprecated'
                    for h in l1.rpc.help()['help']])
    with pytest.raises(RpcError, match=r"Deprecated command.*testrpc-deprecated"):
        l1.rpc.help('testrpc-deprecated')

    assert 'somearg-deprecated' not in str(l1.rpc.listconfigs()['configs'])

    l1.stop()
    l1.daemon.opts["somearg-deprecated"] = "test_opt"

    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    # Will exit with failure code.
    assert l1.daemon.wait() == 1
    assert l1.daemon.is_in_stderr(r"somearg-deprecated=test_opt: deprecated option")

    del l1.daemon.opts["somearg-deprecated"]
    l1.daemon.opts["multiopt"] = ['hello', 'world']
    l1.start()

    # Test that check works as expected.
    assert only_one(l1.rpc.checkthis(["test_libplugin", "name"])['datastore'])['string'] == "foobar"
    with pytest.raises(RpcError, match="key: should be an array"):
        assert l1.rpc.checkthis("badkey")

    with pytest.raises(RpcError, match="key: should be an array"):
        assert l1.rpc.check('checkthis', key="badkey")

    # This works
    assert l1.rpc.check('checkthis', key=["test_libplugin", "name"]) == {'command_to_check': 'checkthis'}

    assert l1.daemon.is_in_log('plugin-test_libplugin: multiopt#0 = hello')
    assert l1.daemon.is_in_log('plugin-test_libplugin: multiopt#1 = world')


def test_libplugin_deprecated(node_factory):
    """Sanity checks for plugins made with libplugin using deprecated args"""
    plugin = os.path.join(os.getcwd(), "tests/plugins/test_libplugin")
    l1 = node_factory.get_node(options={"plugin": plugin,
                                        'somearg-deprecated': 'test_opt depr',
                                        'allow-deprecated-apis': True},
                               # testrpc-deprecated causes a complaint!
                               broken_log='DEPRECATED API USED')

    assert l1.daemon.is_in_log("somearg = test_opt depr")
    l1.rpc.help('testrpc-deprecated')
    assert l1.rpc.call("testrpc-deprecated") == l1.rpc.getinfo()


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_plugin_feature_announce(node_factory):
    """Check that features registered by plugins show up in messages.

    l1 is the node under test, l2 only serves as the counterparty for a
    channel to check the featurebits in the `channel_announcement`. The plugin
    registers an individual featurebit for each of the locations we can stash
    feature bits in:

     - 1 << 201 for `init` messages
     - 1 << 203 for `node_announcement`
     - 1 << 205 for bolt11 invoices

    """
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/feature-test.py')
    l1, l2 = node_factory.line_graph(
        2, opts=[{'plugin': plugin, 'log-level': 'io'}, {}],
        wait_for_announce=True
    )

    # Check the featurebits we've set in the `init` message from
    # feature-test.py.
    assert l1.daemon.is_in_log(r'\[OUT\] 001000021100....{}'
                               .format(expected_peer_features(extra=[201])))

    # Check the invoice featurebit we set in feature-test.py
    inv = l1.rpc.invoice(123, 'lbl', 'desc')['bolt11']
    details = Invoice.decode(inv)
    assert(details.featurebits.int & (1 << 205) != 0)

    # Check the featurebit set in the `node_announcement`
    node = l1.rpc.listnodes(l1.info['id'])['nodes'][0]
    assert node['features'] == expected_node_features(extra=[203])


def test_plugin_feature_remove(node_factory):
    """Check that features registered by plugins get removed if a plugin
    disables itself.

    We set the following feature bits we don't want to include if the plugin is
    disabled during init.
     - 1 << 201 for `init` messages
     - 1 << 203 for `node_announcement`
     - 1 << 205 for bolt11 invoices
    """

    plugin = os.path.join(os.path.dirname(__file__), 'plugins/feature-test.py')
    l1 = node_factory.get_node(options={'plugin': plugin, 'disable-on-init': True})

    # Check that we don't include the features set in getmanifest.
    our_feats = l1.rpc.getinfo()["our_features"]
    assert((int(our_feats["init"], 16) & (1 << 201)) == 0)
    assert((int(our_feats["node"], 16) & (1 << 203)) == 0)
    assert((int(our_feats["invoice"], 16) & (1 << 205)) == 0)


def test_hook_chaining(node_factory):
    """Check that hooks are called in order and the chain exits correctly

    We start two nodes, l2 will have two plugins registering the same hook
    (`htlc_accepted`) but handle different cases:

    - the `odd` plugin only handles the "AA"*32 preimage
    - the `even` plugin only handles the "BB"*32 preimage

    We check that plugins are called in the order they are registering the
    hook, and that they exit the call chain as soon as one plugin returns a
    result that isn't `continue`. On exiting the chain the remaining plugins
    are not called. If no plugin exits the chain we continue to handle
    internally as usual.

    """
    l1, l2 = node_factory.line_graph(2)

    # Start the plugins manually instead of specifying them on the command
    # line, otherwise we cannot guarantee the order in which the hooks are
    # registered.
    p1 = os.path.join(os.path.dirname(__file__), "plugins/hook-chain-odd.py")
    p2 = os.path.join(os.path.dirname(__file__), "plugins/hook-chain-even.py")
    l2.rpc.plugin_start(p1)
    l2.rpc.plugin_start(p2)

    preimage1 = b'\xAA' * 32
    preimage2 = b'\xBB' * 32
    preimage3 = b'\xCC' * 32
    hash1 = sha256(preimage1).hexdigest()
    hash2 = sha256(preimage2).hexdigest()
    hash3 = sha256(preimage3).hexdigest()

    inv = l2.rpc.invoice(123, 'odd', "Odd payment handled by the first plugin",
                         preimage="AA" * 32)['bolt11']
    l1.rpc.xpay(inv)

    # The first plugin will handle this, the second one should not be called.
    assert(l2.daemon.is_in_log(
        r'plugin-hook-chain-odd.py: htlc_accepted called for payment_hash {}'.format(hash1)
    ))
    assert(not l2.daemon.is_in_log(
        r'plugin-hook-chain-even.py: htlc_accepted called for payment_hash {}'.format(hash1)
    ))

    # The second run is with a payment_hash that `hook-chain-even.py` knows
    # about. `hook-chain-odd.py` is called, it returns a `continue`, and then
    # `hook-chain-even.py` resolves it.
    inv = l2.rpc.invoice(
        123, 'even', "Even payment handled by the second plugin", preimage="BB" * 32
    )['bolt11']
    l1.rpc.xpay(inv)
    assert(l2.daemon.is_in_log(
        r'plugin-hook-chain-odd.py: htlc_accepted called for payment_hash {}'.format(hash2)
    ))
    assert(l2.daemon.is_in_log(
        r'plugin-hook-chain-even.py: htlc_accepted called for payment_hash {}'.format(hash2)
    ))

    # And finally an invoice that neither know about, so it should get settled
    # by the internal invoice handling.
    inv = l2.rpc.invoice(123, 'neither', "Neither plugin handles this",
                         preimage="CC" * 32)['bolt11']
    l1.rpc.xpay(inv)
    assert(l2.daemon.is_in_log(
        r'plugin-hook-chain-odd.py: htlc_accepted called for payment_hash {}'.format(hash3)
    ))
    assert(l2.daemon.is_in_log(
        r'plugin-hook-chain-even.py: htlc_accepted called for payment_hash {}'.format(hash3)
    ))


def test_bitcoin_backend(node_factory, bitcoind):
    """
    This tests interaction with the Bitcoin backend, but not specifically bcli
    """
    l1 = node_factory.get_node(start=False, options={"disable-plugin": "bcli"},
                               may_fail=True)

    # We don't start if we haven't all the required methods registered.
    plugin = os.path.join(os.getcwd(), "tests/plugins/bitcoin/part1.py")
    l1.daemon.opts["plugin"] = plugin
    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    l1.daemon.wait_for_log("Missing a Bitcoin plugin command")
    # Will exit with failure code.
    assert l1.daemon.wait() == 1
    assert l1.daemon.is_in_stderr(r"Could not access the plugin for sendrawtransaction")
    # Now we should start if all the commands are registered, even if they
    # are registered by two distincts plugins.
    del l1.daemon.opts["plugin"]
    l1.daemon.opts["plugin-dir"] = os.path.join(os.getcwd(),
                                                "tests/plugins/bitcoin/")
    # (it fails when it tries to use them, so startup fails)
    l1.daemon.start(wait_for_initialized=False)
    l1.daemon.wait_for_log("All Bitcoin plugin commands registered")
    assert l1.daemon.wait() == 1

    # But restarting with just bcli is ok
    del l1.daemon.opts["plugin-dir"]
    del l1.daemon.opts["disable-plugin"]
    l1.start()
    assert l1.daemon.is_in_log("bitcoin-cli initialized and connected to"
                               " bitcoind")


def test_bitcoin_backend_gianttx(node_factory, bitcoind):
    """Test that a giant tx doesn't crash bcli"""
    # This complains about how long fundpsbt took.
    l1 = node_factory.get_node(start=False, broken_log="That's weird: Request .*psbt took")
    # With memleak we spend far too much time gathering backtraces.
    if "LIGHTNINGD_DEV_MEMLEAK" in l1.daemon.env:
        del l1.daemon.env["LIGHTNINGD_DEV_MEMLEAK"]
    l1.start()
    addrs = {addr: 0.00200000 for addr in [l1.rpc.newaddr('bech32')['bech32'] for _ in range(700)]}
    bitcoind.rpc.sendmany("", addrs)
    bitcoind.generate_block(1, wait_for_mempool=1)
    sync_blockheight(bitcoind, [l1])

    l1.rpc.withdraw(bitcoind.getnewaddress(), 'all')
    bitcoind.generate_block(1, wait_for_mempool=1)


def test_bitcoin_bad_estimatefee(node_factory, bitcoind):
    """
    This tests that we don't crash if bitcoind backend gives bad estimatefees.
    """
    plugin = os.path.join(os.getcwd(), "tests/plugins/badestimate.py")
    l1 = node_factory.get_node(options={"disable-plugin": "bcli",
                                        "plugin": plugin,
                                        "badestimate-badorder": True},
                               start=False,
                               may_fail=True)
    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    assert l1.daemon.wait() == 1
    l1.daemon.is_in_stderr(r"badestimate.py error: bad response to estimatefees.feerates \(Blocks must be ascending order: 2 <= 100!\)")

    del l1.daemon.opts["badestimate-badorder"]
    l1.start()

    l2 = node_factory.get_node(options={"disable-plugin": "bcli",
                                        "plugin": plugin})
    # Give me some funds.
    bitcoind.generate_block(5)
    l1.fundwallet(100 * 10**8)
    l1.connect(l2)
    l1.rpc.fundchannel(l2.info["id"], 50 * 10**8)


def test_bcli(node_factory, bitcoind, chainparams):
    """
    This tests the bcli plugin, used to gather Bitcoin data from a local
    bitcoind.
    Mostly sanity checks of the interface..
    """
    l1, l2 = node_factory.get_nodes(2)

    # We cant stop it dynamically
    with pytest.raises(RpcError):
        l1.rpc.plugin_stop("bcli")

    # Failure case of feerate is tested in test_misc.py
    estimates = l1.rpc.call("estimatefees")
    assert 'feerate_floor' in estimates
    assert [f['blocks'] for f in estimates['feerates']] == [2, 6, 12, 100]

    resp = l1.rpc.call("getchaininfo", {"last_height": 0})
    assert resp["chain"] == chainparams['name']
    for field in ["headercount", "blockcount", "ibd"]:
        assert field in resp

    # We shouldn't get upset if we ask for an unknown-yet block
    resp = l1.rpc.call("getrawblockbyheight", {"height": 500})
    assert resp["blockhash"] is resp["block"] is None
    resp = l1.rpc.call("getrawblockbyheight", {"height": 50})
    assert resp["blockhash"] is not None and resp["blockhash"] is not None
    # Some other bitcoind-failure cases for this call are covered in
    # tests/test_misc.py

    l1.fundwallet(10**5)
    l1.connect(l2)
    fc = l1.rpc.fundchannel(l2.info["id"], 10**4 * 3)
    txo = l1.rpc.call("getutxout", {"txid": fc['txid'], "vout": fc['outnum']})
    assert (Millisatoshi(txo["amount"]) == Millisatoshi(10**4 * 3 * 10**3)
            and txo["script"].startswith("0020"))
    l1.rpc.close(l2.info["id"])
    # When output is spent, it should give us null !
    wait_for(lambda: l1.rpc.call("getutxout", {
        "txid": fc['txid'],
        "vout": fc['outnum']
    })['amount'] is None)

    resp = l1.rpc.call("sendrawtransaction", {"tx": "dummy", "allowhighfees": False})
    assert not resp["success"] and "decode failed" in resp["errmsg"]


def test_bcli_sendrawtransaction_already_in_chain(node_factory, bitcoind):
    """Sending a transaction that is already in the chain succeeds: bitcoind
    refuses it as already in the UTXO set, which bcli takes as success."""
    l1 = node_factory.get_node()

    _, txid = l1.fundwallet(10**6)
    rawtx = bitcoind.rpc.gettransaction(txid)["hex"]

    resp = l1.rpc.call("sendrawtransaction", {"tx": rawtx, "allowhighfees": False})
    assert resp["success"], resp
    # The message differs between bitcoind versions, the error code does not.
    assert "error code: -27" in resp["errmsg"]


def test_bcli_concurrent(node_factory, bitcoind, executor):
    """Test bcli handles concurrent requests while `getblockfrompeer` retry is active.

    Simulates a pruned node scenario where getblock initially fails. The bcli
    plugin should use getblockfrompeer to fetch the block from peers, then
    retry `getblock` successfully. Meanwhile, other concurrent requests
    (`getchaininfo`, `estimatefees`) should complete normally.
    """
    retry_count = 5
    getblockfrompeer_count = 0

    def mock_getblock(r):
        if getblockfrompeer_count >= retry_count:
            brpc = RawProxy(btc_conf_file=bitcoind.conf_file)
            return {
                "result": brpc._call(r["method"], *r["params"]),
                "error": None,
                "id": r["id"]
            }
        return {
            "id": r["id"],
            "result": None,
            "error": {"code": -1, "message": "Block not available (pruned data)"}
        }

    def mock_getpeerinfo(r):
        return {"id": r["id"], "result": [{"id": 1, "services": "000000000000040d"}]}

    def mock_getblockfrompeer(r):
        nonlocal getblockfrompeer_count
        getblockfrompeer_count += 1
        return {"id": r["id"], "result": {}}

    l1 = node_factory.get_node(start=False)
    l1.daemon.rpcproxy.mock_rpc("getblock", mock_getblock)
    l1.daemon.rpcproxy.mock_rpc("getpeerinfo", mock_getpeerinfo)
    l1.daemon.rpcproxy.mock_rpc("getblockfrompeer", mock_getblockfrompeer)
    l1.start(wait_for_bitcoind_sync=False)

    # Submit concurrent bcli requests, `getrawblockbyheight` hits a retry path.
    block_future = executor.submit(l1.rpc.call, "getrawblockbyheight", {"height": 1})
    chaininfo_futures = []
    fees_futures = []
    for _ in range(5):
        chaininfo_futures.append(executor.submit(l1.rpc.call, "getchaininfo", {"last_height": 0}))
        fees_futures.append(executor.submit(l1.rpc.call, "estimatefees"))

    block_result = block_future.result(TIMEOUT)
    assert "blockhash" in block_result
    assert "block" in block_result

    for fut in chaininfo_futures:
        result = fut.result(TIMEOUT)
        assert "chain" in result
        assert "blockcount" in result

    for fut in fees_futures:
        result = fut.result(TIMEOUT)
        assert "feerates" in result
        assert "feerate_floor" in result

    assert getblockfrompeer_count == retry_count


def test_bcli_retry_timeout(node_factory, bitcoind):
    """Test that lightningd crashes when getblock retries are exhausted.

    Currently, when bcli returns an error after retry timeout, lightningd's
    get_bitcoin_result() calls fatal(). This test documents that behavior.
    """
    getblockfrompeer_count = 0

    def mock_getblock(r):
        return {
            "id": r["id"],
            "result": None,
            "error": {"code": -1, "message": "Block not available (pruned data)"}
        }

    def mock_getpeerinfo(r):
        return {"id": r["id"], "result": [{"id": 1, "services": "000000000000040d"}]}

    def mock_getblockfrompeer(r):
        nonlocal getblockfrompeer_count
        getblockfrompeer_count += 1
        return {"id": r["id"], "result": {}}

    l1 = node_factory.get_node(may_fail=True,
                               broken_log=r'getrawblockbyheight|FATAL SIGNAL|backtrace',
                               options={"bitcoin-retry-timeout": 3})
    sync_blockheight(bitcoind, [l1])

    l1.daemon.rpcproxy.mock_rpc("getblock", mock_getblock)
    l1.daemon.rpcproxy.mock_rpc("getpeerinfo", mock_getpeerinfo)
    l1.daemon.rpcproxy.mock_rpc("getblockfrompeer", mock_getblockfrompeer)

    # Mine a new block - lightningd will try to fetch it and crash.
    bitcoind.generate_block(1)

    l1.daemon.wait_for_log(r"timed out after 3 seconds")
    assert l1.daemon.wait() != 0
    assert getblockfrompeer_count > 0


def gettxout_failing(times=None):
    """A bitcoind proxy mock for `gettxout` that fails the way bitcoind does
    while it starts up: `times` times, then lets the calls through (never,
    if None)."""
    failed = 0

    def mock(r):
        nonlocal failed
        if times is not None and failed >= times:
            return None
        failed += 1
        return {"id": r["id"], "result": None,
                "error": {"code": -28, "message": "Loading block index..."}}
    return mock


def test_bcli_getutxout_failure(node_factory, bitcoind):
    """A failed `gettxout` doesn't make bcli answer that the output is
    spent: it retries, and fails once `bitcoin-retry-timeout` has passed."""
    l1 = node_factory.get_node(options={"bitcoin-retry-timeout": 5})
    _, txid = l1.fundwallet(10**6)
    out = only_one([o for o in l1.rpc.listfunds()["outputs"] if o["txid"] == txid])
    args = {"txid": txid, "vout": out["output"]}

    # An error that retrying can't fix comes back at once.
    with pytest.raises(RpcError, match=r"command failed \(error code: -8"):
        l1.rpc.call("getutxout", {"txid": "zz", "vout": 0})

    l1.daemon.rpcproxy.mock_rpc("gettxout", gettxout_failing(times=2))
    txo = l1.rpc.call("getutxout", args)
    assert txo == {"amount": f"{10**6}sat", "script": out["scriptpubkey"]}
    assert l1.daemon.rpcproxy.mock_counts["gettxout"] == 3

    l1.daemon.rpcproxy.mock_rpc("gettxout", gettxout_failing())
    with pytest.raises(RpcError, match="timeout on transient error"):
        l1.rpc.call("getutxout", args)


def test_bcli_getutxout_failure_fundchannel_cancel(node_factory, bitcoind):
    """With `gettxout` failing for a while, `fundchannel_cancel` still finds
    the funding tx, which was broadcast by another wallet (here bitcoind),
    and doesn't forget the channel."""
    l1, l2 = node_factory.get_nodes(2)
    l1.fundwallet(10**7)
    l1.connect(l2)

    amount = 10**6
    start = l1.rpc.fundchannel_start(l2.info["id"], amount)
    prep = l1.rpc.txprepare([{start["funding_address"]: amount}])
    l1.rpc.fundchannel_complete(l2.info["id"], prep["psbt"])
    signed = l1.rpc.signpsbt(prep["psbt"])["signed_psbt"]
    bitcoind.rpc.sendrawtransaction(l1.rpc.dev_finalizepsbt(signed)["tx"])

    l1.daemon.rpcproxy.mock_rpc("gettxout", gettxout_failing(times=2))
    with pytest.raises(RpcError, match="funding transaction has been broadcast"):
        l1.rpc.fundchannel_cancel(l2.info["id"])
    only_one(l1.rpc.listpeerchannels(l2.info["id"])["channels"])


@unittest.skipIf(TEST_NETWORK != 'regtest', 'p2tr addresses not supported by elementsd')
def test_hook_crash(node_factory, executor, bitcoind):
    """Verify that we fail over if a plugin crashes while handling a hook.

    We create a star topology, with l1 opening channels to the other nodes,
    and then triggering the plugins on those nodes in order to exercise the
    hook chain. p0 is the interesting plugin because as soon as it get called
    for the htlc_accepted hook it'll crash on purpose. We should still make it
    through the chain, the plugins should all be called and the payment should
    still go through.

    """
    p0 = os.path.join(os.path.dirname(__file__), "plugins/hook-crash.py")
    p1 = os.path.join(os.path.dirname(__file__), "plugins/hook-chain-odd.py")
    p2 = os.path.join(os.path.dirname(__file__), "plugins/hook-chain-even.py")
    perm = [
        (p0, p1, p2),  # Crashing plugin is first in chain
        (p1, p0, p2),  # Crashing plugin is in the middle of the chain
        (p1, p2, p0),  # Crashing plugin is last in chain
    ]

    l1 = node_factory.get_node()
    nodes = [node_factory.get_node() for _ in perm]

    # For simplicity, give us N UTXOs to spend.
    addr = l1.rpc.newaddr('p2tr')['p2tr']
    for n in nodes:
        bitcoind.rpc.sendtoaddress(addr, (FUNDAMOUNT + 30000) / 10**8)
    bitcoind.generate_block(1, wait_for_mempool=len(nodes))
    sync_blockheight(bitcoind, [l1])

    # Start them in any order and we should still always end up with each
    # plugin being called and ultimately the `pay` call should succeed:
    for plugins, n in zip(perm, nodes):
        for p in plugins:
            n.rpc.plugin_start(p)
        l1.connect(n)
        l1.rpc.fundchannel(n.info['id'], FUNDAMOUNT)

    # Mine txs first.
    mine_funding_to_announce(bitcoind, [l1] + nodes, num_blocks=6, wait_for_mempool=len(nodes))

    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 2 * len(nodes))

    # Start an RPC call that should error once the plugin crashes.
    f1 = executor.submit(nodes[0].rpc.hold_rpc_call)

    futures = []
    for n in nodes:
        inv = n.rpc.invoice(123, "lbl", "desc")['bolt11']
        futures.append(executor.submit(l1.rpc.xpay, inv))

    for n in nodes:
        n.daemon.wait_for_logs([
            r'Plugin is about to crash.',
            r'plugin-hook-chain-odd.py: htlc_accepted called for payment_hash',
            r'plugin-hook-chain-even.py: htlc_accepted called for payment_hash',
        ])

    # Collect the results:
    [f.result(TIMEOUT) for f in futures]

    # Make sure the RPC call was terminated with the correct error
    with pytest.raises(RpcError, match=r'Plugin terminated before replying'):
        f1.result(10)


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_feature_set(node_factory):
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/show_feature_set.py')
    l1 = node_factory.get_node(options={"plugin": plugin})

    fs = l1.rpc.call('getfeatureset')

    assert fs['init'] == expected_peer_features()
    assert fs['node'] == expected_node_features()
    assert fs['channel'] == expected_channel_features()
    assert 'invoice' in fs


def test_replacement_payload(node_factory):
    """Test that htlc_accepted plugin hook can replace payload"""
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/replace_payload.py')
    l1, l2 = node_factory.line_graph(
        2,
        opts=[{}, {"plugin": plugin}],
        wait_for_announce=True
    )

    # Replace with an invalid payload.
    l2.rpc.call('setpayload', ['0000'])
    inv = l2.rpc.invoice(123, 'test_replacement_payload', 'test_replacement_payload')['bolt11']
    with pytest.raises(RpcError, match=r"Unexpected error \(invalid_onion_payload\) from final node"):
        l1.rpc.xpay(inv)

    # Replace with valid payload, but corrupt payment_secret
    l2.rpc.call('setpayload', ['corrupt_secret'])

    with pytest.raises(RpcError, match=r"Destination said it doesn't know invoice: incorrect_or_unknown_payment_details"):
        l1.rpc.xpay(inv)

    assert l2.daemon.wait_for_log("Attempt to pay.*with wrong payment_secret")


def test_watchtower(node_factory, bitcoind, directory, chainparams):
    """Test watchtower hook.

    l1 and l2 open a channel, make a couple of updates and then l1 cheats on
    l2 while that one is offline. The watchtower plugin meanwhile stashes all
    the penalty transactions and we release the one matching the offending
    commitment transaction.

    """
    p = os.path.join(os.path.dirname(__file__), "plugins/watchtower.py")
    l1, l2 = node_factory.line_graph(
        2,
        opts=[{'may_fail': True,
               'broken_log': r"onchaind-chan#[0-9]*: Could not find resolution for output .*: did \*we\* cheat\?"},
              {'plugin': p}]
    )
    channel_id = l1.rpc.listpeerchannels()['channels'][0]['channel_id']

    # Force a new commitment
    l1.rpc.xpay(l2.rpc.invoice(25000000, 'lbl1', 'desc1')['bolt11'])

    tx = l1.rpc.dev_sign_last_tx(l2.info['id'])['tx']

    # Now make sure it is out of date
    l1.rpc.xpay(l2.rpc.invoice(25000000, 'lbl2', 'desc2')['bolt11'])

    # l2 stops watching the chain, allowing the watchtower to react
    l2.stop()

    # Now l1 cheats
    bitcoind.rpc.sendrawtransaction(tx)
    time.sleep(1)
    bitcoind.generate_block(1)

    wt_file = os.path.join(
        l2.daemon.lightning_dir,
        chainparams['name'],
        'watchtower.csv'
    )

    cheat_tx = bitcoind.rpc.decoderawtransaction(tx)
    lastcommitnum = 0
    with open(wt_file, 'r') as f:
        for l in f:
            txid, penalty, channel_id_hook, commitnum = l.strip().split(', ')
            assert lastcommitnum == int(commitnum)
            assert channel_id_hook == channel_id
            lastcommitnum += 1
            if txid == cheat_tx['txid']:
                # This one should succeed, since it is a response to the cheat_tx
                bitcoind.rpc.sendrawtransaction(penalty)
                break

    # Need this to check that l2 gets the funds
    penalty_meta = bitcoind.rpc.decoderawtransaction(penalty)

    time.sleep(1)
    bitcoind.generate_block(1)

    # Make sure l2's normal penalty_tx doesn't reach the network
    def mock_sendrawtransaction(tx):
        print("NOT broadcasting", tx)

    l2.daemon.rpcproxy.mock_rpc('sendrawtransaction', mock_sendrawtransaction)

    # Restart l2, and it should continue where the watchtower left off:
    l2.start()

    # l2 notices that there has been a unilateral close from l1.
    l2.daemon.wait_for_log(r'Peer permanent failure in')

    # Now make sure the penalty output ends up in our wallet
    fund_txids = [o['txid'] for o in l2.rpc.listfunds()['outputs']]
    assert(penalty_meta['txid'] in fund_txids)


def test_plugin_fail(node_factory):
    """Test that a plugin which fails (not during a command)"""
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/fail_by_itself.py')
    l1 = node_factory.get_node(options={"plugin": plugin})

    time.sleep(2)
    # It should clean up!
    assert 'failcmd' not in [h['command'] for h in l1.rpc.help()['help']]
    # Can happen *before* the 'Server started with public key'
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log(r': exited during normal operation')

    l1.rpc.plugin_start(plugin)
    time.sleep(2)
    # It should clean up!
    assert 'failcmd' not in [h['command'] for h in l1.rpc.help()['help']]
    l1.daemon.wait_for_log(r': exited during normal operation')


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_coin_movement_notices(node_factory, bitcoind, chainparams):
    """Verify that channel coin movements are triggered correctly.  """

    l1_l2_mvts = [
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 0, 'tags': ['channel_open']},
        {'type': 'channel_mvt', 'credit_msat': 100001001, 'debit_msat': 0, 'tags': ['routed'], 'fees_msat': '1001msat'},
        {'type': 'channel_mvt', 'credit_msat': 0, 'debit_msat': 50000000, 'tags': ['routed'], 'fees_msat': '501msat'},
        {'type': 'channel_mvt', 'credit_msat': 100000000, 'debit_msat': 0, 'tags': ['invoice'], 'fees_msat': '0msat'},
        {'type': 'channel_mvt', 'credit_msat': 0, 'debit_msat': 50000000, 'tags': ['invoice'], 'fees_msat': '0msat'},
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 100001001, 'tags': ['channel_close']},
    ]

    l2_l3_mvts = [
        {'type': 'chain_mvt', 'credit_msat': 1000000000, 'debit_msat': 0, 'tags': ['channel_open', 'opener']},
        {'type': 'channel_mvt', 'credit_msat': 0, 'debit_msat': 100000000, 'tags': ['routed'], 'fees_msat': '1001msat'},
        {'type': 'channel_mvt', 'credit_msat': 50000501, 'debit_msat': 0, 'tags': ['routed'], 'fees_msat': '501msat'},
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 950000501, 'tags': ['channel_close']},
    ]

    l3_l2_mvts = [
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 0, 'tags': ['channel_open']},
        {'type': 'channel_mvt', 'credit_msat': 100000000, 'debit_msat': 0, 'tags': ['invoice'], 'fees_msat': '0msat'},
        {'type': 'channel_mvt', 'credit_msat': 0, 'debit_msat': 50000501, 'tags': ['invoice'], 'fees_msat': '501msat'},
        {'type': 'chain_mvt', 'credit_msat': 0, 'debit_msat': 49999499, 'tags': ['channel_close']},
    ]

    coin_plugin = os.path.join(os.getcwd(), 'tests/plugins/coin_movements.py')
    l1, l2, l3 = node_factory.line_graph(3, opts=[
        {'may_reconnect': True},
        {'may_reconnect': True, 'plugin': coin_plugin},
        {'may_reconnect': True, 'plugin': coin_plugin},
    ], wait_for_announce=True)

    mine_funding_to_announce(bitcoind, [l1, l2, l3])
    wait_for(lambda: len(l1.rpc.listchannels()['channels']) == 4)
    amount = 10**8

    inv = l3.rpc.invoice(amount, "first", "desc")
    payment_hash13 = inv['payment_hash']
    route = l1.single_route(l3.info['id'], amount)

    # status: offered -> settled
    l1.rpc.sendpay(route, payment_hash13, payment_secret=inv['payment_secret'])
    l1.rpc.waitsendpay(payment_hash13)

    # status: offered -> failed
    route = l1.single_route(l3.info['id'], amount)
    payment_hash13 = "f" * 64
    with pytest.raises(RpcError):
        l1.rpc.sendpay(route, payment_hash13, payment_secret=inv['payment_secret'])
        l1.rpc.waitsendpay(payment_hash13)

    # go the other direction
    inv = l1.rpc.invoice(amount // 2, "first", "desc")
    payment_hash31 = inv['payment_hash']
    route = l3.single_route(l1.info['id'], amount // 2)
    l3.rpc.sendpay(route, payment_hash31, payment_secret=inv['payment_secret'])
    l3.rpc.waitsendpay(payment_hash31)

    # receive a payment (endpoint)
    inv = l2.rpc.invoice(amount, "first", "desc")
    payment_hash12 = inv['payment_hash']
    route = l1.single_route(l2.info['id'], amount)
    l1.rpc.sendpay(route, payment_hash12, payment_secret=inv['payment_secret'])
    l1.rpc.waitsendpay(payment_hash12)

    # send a payment (originator)
    inv = l1.rpc.invoice(amount // 2, "second", "desc")
    payment_hash21 = inv['payment_hash']
    # Make sure previous completely settled
    wait_for(lambda: only_one(l2.rpc.listpeerchannels(l1.info['id'])['channels'])['htlcs'] == [])
    route = l2.single_route(l1.info['id'], amount // 2)
    l2.rpc.sendpay(route, payment_hash21, payment_secret=inv['payment_secret'])
    l2.rpc.waitsendpay(payment_hash21)

    # Make sure coin_movements.py sees event before we restart!
    l2.daemon.wait_for_log(f"plugin-coin_movements.py: coin movement: .*'payment_hash': '{payment_hash21}'")

    # restart to test index
    l2.restart()
    wait_for(lambda: all(c['state'] == 'CHANNELD_NORMAL' for c in l2.rpc.listpeerchannels()["channels"]))

    # close the channels down
    chan1 = l2.get_channel_scid(l1)
    chan3 = l2.get_channel_scid(l3)
    chanid_1 = first_channel_id(l2, l1)
    chanid_3 = first_channel_id(l2, l3)

    l2.rpc.close(chan1)
    l2.daemon.wait_for_logs([
        ' to CLOSINGD_COMPLETE',
        'sendrawtx exit 0',
    ])
    assert account_balance(l2, chanid_1) == 100001001
    bitcoind.generate_block(6)
    sync_blockheight(bitcoind, [l2])
    l2.daemon.wait_for_log('{}.*FUNDING_TRANSACTION/FUNDING_OUTPUT->MUTUAL_CLOSE depth'.format(l1.info['id']))

    l2.rpc.close(chan3)
    l2.daemon.wait_for_logs([
        ' to CLOSINGD_COMPLETE',
        'sendrawtx exit 0',
    ])
    assert account_balance(l2, chanid_3) == 950000501
    bitcoind.generate_block(6)
    sync_blockheight(bitcoind, [l2])
    l2.daemon.wait_for_log('{}.*FUNDING_TRANSACTION/FUNDING_OUTPUT->MUTUAL_CLOSE depth'.format(l3.info['id']))
    l3.daemon.wait_for_log('Resolved FUNDING_TRANSACTION/FUNDING_OUTPUT by MUTUAL_CLOSE')

    # Ending channel balance should be zero
    assert account_balance(l2, chanid_1) == 0
    assert account_balance(l2, chanid_3) == 0

    # Verify we recorded all the movements we expect
    check_coin_moves(l3, chanid_3, l3_l2_mvts, chainparams)
    check_coin_moves(l2, chanid_1, l1_l2_mvts, chainparams)
    check_coin_moves(l2, chanid_3, l2_l3_mvts, chainparams)


def test_important_plugin(node_factory):
    # Cache it here.
    pluginsdir = os.path.join(os.path.dirname(__file__), "plugins")

    l1 = node_factory.get_node(options={"important-plugin": os.path.join(pluginsdir, "nonexistent")},
                               may_fail=True, expect_fail=True,
                               # Other plugins can complain as lightningd stops suddenly:
                               broken_log='Plugin marked as important, shutting down lightningd|Reading sync lightningd: Connection reset by peer|Reading sync lightningd: Bad file descriptor|Lost connection to the RPC socket|Plugin terminated before replying to RPC call|plugin-cln-xpay: askrene-create-layer failed with.*Unknown command',
                               start=False)

    l1.daemon.start(wait_for_initialized=False, stderr_redir=True)
    # Will exit with failure code.
    assert l1.daemon.wait() == 1
    assert l1.daemon.is_in_stderr(r"Failed to register .*nonexistent: No such file or directory")

    # Check we exit if the important plugin dies.
    l1.daemon.opts['important-plugin'] = os.path.join(pluginsdir, "fail_by_itself.py")

    l1.daemon.start(wait_for_initialized=False)
    # Will exit with failure code.
    assert l1.daemon.wait() == 1
    l1.daemon.wait_for_log(r'fail_by_itself.py: Plugin marked as important, shutting down lightningd')

    # Check if the important plugin is disabled, we run as normal.
    l1.daemon.opts['disable-plugin'] = "fail_by_itself.py"
    l1.daemon.start()
    # Make sure we can call into a plugin RPC (this is from `bcli`) even
    # if fail_by_itself.py is disabled.
    l1.rpc.call("estimatefees", {})
    l1.stop()

    # Check if an important plugin dies later, we fail.
    del l1.daemon.opts['disable-plugin']
    l1.daemon.opts['important-plugin'] = os.path.join(pluginsdir, "suicidal_plugin.py")

    l1.start()

    with pytest.raises(RpcError):
        l1.rpc.call("die", {})

    # Should exit with exitcode 1
    l1.daemon.wait_for_log('suicidal_plugin.py: Plugin marked as important, shutting down lightningd')
    assert l1.daemon.wait() == 1
    l1.stop()

    # Check that if a builtin plugin dies, we fail.
    start = l1.daemon.logsearch_start
    l1.start()
    # Reset logsearch_start, since this will predate message that start() looks for.
    l1.daemon.logsearch_start = start
    line = l1.daemon.wait_for_log(r'.*started\([0-9]*\).*plugins/pay')
    pidstr = re.search(r'.*started\(([0-9]*)\).*plugins/pay', line).group(1)

    # Kill pay.
    os.kill(int(pidstr), signal.SIGKILL)
    l1.daemon.wait_for_log('pay: Plugin marked as important, shutting down lightningd')
    # Should exit with exitcode 1
    assert l1.daemon.wait() == 1
    l1.stop()


def test_dev_builtin_plugins_unimportant(node_factory):
    l1 = node_factory.get_node(options={"dev-builtin-plugins-unimportant": None})
    l1.rpc.plugin_stop(plugin="pay")


def test_htlc_accepted_hook_crash(node_factory, executor):
    """Test that we do not hang incoming HTLCs if the hook plugin crashes.

    Reproduces #3748.
    """
    plugin = os.path.join(os.getcwd(), 'tests/plugins/htlc_accepted-crash.py')
    l1 = node_factory.get_node()
    l2 = node_factory.get_node(
        options={'plugin': plugin},
        broken_log='plugin-htlc_accepted-crash.py: Hook handler for htlc_accepted failed with an exception. Returning safe fallback response'
    )
    l1.connect(l2)
    l1.fundchannel(l2)

    i = l2.rpc.invoice(500, "crashpls", "crashpls")['bolt11']

    # This should still succeed

    f = executor.submit(l1.rpc.xpay, i)

    l2.daemon.wait_for_log(r'Crashing on purpose...')
    l2.daemon.wait_for_log(
        r'Hook handler for htlc_accepted failed with an exception.'
    )

    with pytest.raises(RpcError, match=r'Unexpected error \(temporary_node_failure\) from final node: disabling'):
        f.result(TIMEOUT)


def test_notify(node_factory):
    """Test that notifications from plugins get ignored"""
    plugins = [os.path.join(os.getcwd(), 'tests/plugins/notify.py'),
               os.path.join(os.getcwd(), 'tests/plugins/notify2.py')]
    l1 = node_factory.get_node(options={'plugin': plugins})

    assert l1.rpc.call('make_notify') == 'This worked'
    assert l1.rpc.call('call_make_notify') == 'This worked'

    out = subprocess.check_output(['cli/lightning-cli',
                                   '--network={}'.format(TEST_NETWORK),
                                   '--lightning-dir={}'
                                   .format(l1.daemon.lightning_dir),
                                   'make_notify']).decode('utf-8').splitlines(keepends=True)
    assert out[0] == '# Beginning stage 1\n'
    assert out[1] == '\r'
    for i in range(100):
        assert out[2 + i].startswith("# Stage 1/2 {:>3}/100 |".format(1 + i))
        if i == 99:
            assert out[2 + i].endswith("|\n")
        else:
            assert out[2 + i].endswith("|\r")

    # These messages are DEBUG level, and default is INFO, so there is no
    # "'# Beginning stage 2\n'
    assert out[102] == '\r'
    for i in range(10):
        assert out[103 + i].startswith("# Stage 2/2 {:>2}/10 |".format(1 + i))
        if i == 9:
            assert out[103 + i].endswith("|\n")
        else:
            assert out[103 + i].endswith("|\r")
    assert out[113] == '"This worked"\n'
    assert len(out) == 114

    # At debug level, we get the second prompt.
    out = subprocess.check_output(['cli/lightning-cli',
                                   '--network={}'.format(TEST_NETWORK),
                                   '--lightning-dir={}'
                                   .format(l1.daemon.lightning_dir),
                                   '-N', 'debug',
                                   'make_notify']).decode('utf-8').splitlines()
    assert out[0] == '# Beginning stage 1'
    assert out[1] == ''
    for i in range(100):
        assert out[2 + i].startswith("# Stage 1/2 {:>3}/100 |".format(1 + i))
        assert out[2 + i].endswith("|")
    assert out[102] == '# Beginning stage 2'
    assert out[103] == ''
    for i in range(10):
        assert out[104 + i].startswith("# Stage 2/2 {:>2}/10 |".format(1 + i))
        assert out[104 + i].endswith("|")
    assert out[114] == '"This worked"'
    assert len(out) == 115

    # none suppresses
    out = subprocess.check_output(['cli/lightning-cli',
                                   '--network={}'.format(TEST_NETWORK),
                                   '--lightning-dir={}'
                                   .format(l1.daemon.lightning_dir),
                                   '--notifications=none',
                                   'make_notify']).decode('utf-8').splitlines()
    assert out == ['"This worked"']


def test_htlc_accepted_hook_failmsg(node_factory):
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/htlc_accepted-failmessage.py')
    l1, l2 = node_factory.line_graph(2, opts=[{}, {'plugin': plugin}])

    # First let's test the newer failure_message, which should get passed
    # through without being mapped.
    tests = {
        '2002': 'temporary_node_failure',
        '400F' + 12 * '00': 'incorrect_or_unknown_payment_details',
        '4009': 'required_channel_feature_missing',
        '4016' + 3 * '00': 'invalid_onion_payload',
    }

    for failmsg, expected in tests.items():
        l2.rpc.setfailmsg(msg=failmsg)
        inv = l2.rpc.invoice(42, 'failmsg{}'.format(failmsg), '')['bolt11']
        with pytest.raises(RpcError, match=expected):
            l1.rpc.xpay(inv)


def test_htlc_accepted_hook_fail_blinded_intro(node_factory):
    """Blinded introduction node must return invalid_onion_blinding on forward fails."""

    def setup(plugin):
        plugin.reply = {"result": "continue"}

        @plugin.hook("htlc_accepted")
        def on_htlc_accepted(htlc, onion, plugin, **kwargs):
            return plugin.reply

        @plugin.method("setreply")
        def setreply(plugin, reply):
            plugin.reply = reply
            return {}

    l1 = node_factory.get_node()
    l2 = node_factory.get_node(
        inline_plugin=setup,
        options={"dev-allow-localhost": None},
        broken_log=r"Plugin returned a preimage .* doesn't match the HTLC hash",
    )
    l3 = node_factory.get_node()
    node_factory.join_nodes([l1, l2], announce_channels=True, wait_for_announce=True)
    node_factory.join_nodes([l2, l3], announce_channels=False)
    wait_for(lambda: len(l3.rpc.listnodes()["nodes"]) == 2)

    blockheight = l1.rpc.getinfo()["blockheight"]

    # 2-hop blinded path: l2 is the introduction node forwarding to l3.
    offer = l3.rpc.offer("any")
    inv = l1.rpc.fetchinvoice(offer["bolt12"], 1000)
    decoded = l1.rpc.decode(inv["invoice"])
    path_info = only_one(decoded["invoice_paths"])
    assert path_info["first_node_id"] == l2.info["id"]
    path = path_info["path"]
    assert len(path) == 2

    mid_tlvs = TlvPayload()
    mid_tlvs.add_field(10, bytes.fromhex(path[0]["encrypted_recipient_data"]))
    mid_tlvs.add_field(12, bytes.fromhex(path_info["first_path_key"]))

    final_tlvs = TlvPayload()
    final_tlvs.add_field(2, tu64_encode(1000))
    final_tlvs.add_field(4, tu64_encode(blockheight + 18))
    final_tlvs.add_field(10, bytes.fromhex(path[1]["encrypted_recipient_data"]))
    final_tlvs.add_field(18, tu64_encode(1000))

    hops = [
        {"pubkey": l2.info["id"], "payload": mid_tlvs.to_bytes().hex()},
        {"pubkey": path[1]["blinded_node_id"], "payload": final_tlvs.to_bytes().hex()},
    ]
    first_hop = {"id": l2.info["id"], "amount_msat": 1001, "delay": 18 + 6}

    for reply in [
        {"result": "fail", "failure_message": "2002"},
        {"result": "fail", "failure_onion": "00" * 292},
        {"result": "resolve", "payment_key": "00" * 32},
    ]:
        l2.rpc.setreply(reply)
        onion = l1.rpc.createonion(hops=hops, assocdata=decoded["invoice_payment_hash"])
        l1.rpc.sendonion(
            onion=onion["onion"],
            first_hop=first_hop,
            payment_hash=decoded["invoice_payment_hash"],
            shared_secrets=onion["shared_secrets"],
        )
        with pytest.raises(RpcError, match="WIRE_INVALID_ONION_BLINDING") as err:
            l1.rpc.waitsendpay(decoded["invoice_payment_hash"])
        assert err.value.error["data"]["erring_index"] == 1

    # 1-hop blinded path: l2 is both introduction and final node, so BOLT #4
    # does not replace its error with invalid_onion_blinding.
    offer_final = l2.rpc.offer("any")
    inv_final = l1.rpc.fetchinvoice(offer_final["bolt12"], 1000)
    decoded_final = l1.rpc.decode(inv_final["invoice"])
    path_info_final = only_one(decoded_final["invoice_paths"])
    assert path_info_final["first_node_id"] == l2.info["id"]
    path_final = path_info_final["path"]
    assert len(path_final) == 1

    single_tlvs = TlvPayload()
    single_tlvs.add_field(2, tu64_encode(1000))
    single_tlvs.add_field(4, tu64_encode(blockheight + 18))
    single_tlvs.add_field(10, bytes.fromhex(path_final[0]["encrypted_recipient_data"]))
    single_tlvs.add_field(12, bytes.fromhex(path_info_final["first_path_key"]))
    single_tlvs.add_field(18, tu64_encode(1000))

    onion_final = l1.rpc.createonion(
        hops=[{"pubkey": l2.info["id"], "payload": single_tlvs.to_bytes().hex()}],
        assocdata=decoded_final["invoice_payment_hash"],
    )
    l2.rpc.setreply({"result": "fail", "failure_message": "2002"})
    l1.rpc.sendonion(
        onion=onion_final["onion"],
        first_hop={"id": l2.info["id"], "amount_msat": 1000, "delay": 18},
        payment_hash=decoded_final["invoice_payment_hash"],
        shared_secrets=onion_final["shared_secrets"],
    )
    with pytest.raises(RpcError, match="WIRE_TEMPORARY_NODE_FAILURE") as err:
        l1.rpc.waitsendpay(decoded_final["invoice_payment_hash"])
    assert err.value.error["data"]["erring_index"] == 1


def test_htlc_accepted_hook_customtlvs(node_factory):
    """ Passes an custom extra tlv field to the hooks return that should be set
        as the `update_add_htlc_tlvs` in the `update_add_htlc` message on
        forwards.
    """
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/htlc_accepted-customtlv.py')
    l1, l2, l3 = node_factory.line_graph(3, opts=[{}, {'plugin': plugin}, {'plugin': plugin}], wait_for_announce=True)

    # Single tlv - Check that we receive the extra tlv at l3 attached by l2.
    single_tlv = "fe00010001012a"  # represents type: 65537, lenght: 1, value: 42
    l2.rpc.setcustomtlvs(tlvs=single_tlv)
    inv = l3.rpc.invoice(1000, 'customtlvs-singletlv', '')['bolt11']
    l1.rpc.xpay(inv)
    l3.daemon.wait_for_log(f"called htlc accepted hook with extra_tlvs: {single_tlv}")

    # Mutliple tlvs - Check that we recieve multiple extra tlvs at l3 attached by l2.
    multi_tlv = "fdffff012afe00010001020539"  # represents type: 65535, length: 1, value: 42 and type: 65537, length: 2, value: 1337
    l2.rpc.setcustomtlvs(tlvs=multi_tlv)
    inv = l3.rpc.invoice(1000, 'customtlvs-multitlvs', '')['bolt11']
    l1.rpc.xpay(inv)
    l3.daemon.wait_for_log(f"called htlc accepted hook with extra_tlvs: {multi_tlv}")


def test_htlc_accepted_hook_malformedtlvs(node_factory):
    """ Passes an custom extra tlv field to the hooks return that is malformed
        and should cause a broken log.
        l1 -- l2 -- l3
    """
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/htlc_accepted-customtlv.py')
    l1, l2, l3 = node_factory.line_graph(3, opts=[{}, {'plugin': plugin, 'broken_log': "lightningd: ", 'may_fail': True}, {}], wait_for_announce=True)

    mal_tlv = "fe00010001020539fdffff012a"  # is malformed, types are 65537 and 65535 not in asc order.
    l2.rpc.setcustomtlvs(tlvs=mal_tlv)
    inv = l3.rpc.invoice(1000, 'customtlvs-maltlvs', '')
    phash = inv['payment_hash']
    route = l1.single_route(l3.info['id'], 1000)

    # Here shouldn't use `pay` command because l2 should fail with a broken log.
    l1.rpc.sendpay(route, phash, payment_secret=inv['payment_secret'])
    assert l2.daemon.wait_for_log("BROKEN.*htlc_accepted_hook returned bad extra_tlvs")


def test_hook_dep(node_factory):
    dep_a = os.path.join(os.path.dirname(__file__), 'plugins/dep_a.py')
    dep_b = os.path.join(os.path.dirname(__file__), 'plugins/dep_b.py')
    dep_c = os.path.join(os.path.dirname(__file__), 'plugins/dep_c.py')
    l1, l2, l3 = node_factory.line_graph(3, opts=[{},
                                                  {'plugin': dep_b},
                                                  {'plugin': [dep_a, dep_b]}])

    # l2 complains about the two unknown plugins, only.
    # (Could be already past)
    l2.daemon.logsearch_start = 0
    l2.daemon.wait_for_logs(["unknown plugin dep_a.py",
                             "unknown plugin dep_c.py"])
    assert not l2.daemon.is_in_log("unknown plugin (?!dep_a.py|dep_c.py)")
    logstart = l2.daemon.logsearch_start

    # l3 complains about the dep_c, only.
    assert l3.daemon.is_in_log("unknown plugin dep_c.py")
    assert not l3.daemon.is_in_log("unknown plugin (?!dep_c.py)")

    # A says it has to be before B.
    l2.rpc.plugin_start(plugin=dep_a)
    l2.daemon.wait_for_log(r"started.*dep_a.py")
    # Still doesn't know about c.
    assert l2.daemon.is_in_log("unknown plugin dep_c.py", logstart)

    l1.pay(l2, 100000)
    # They must be called in this order!
    l2.daemon.wait_for_log(r"dep_a.py: htlc_accepted called")
    l2.daemon.wait_for_log(r"dep_b.py: htlc_accepted called")

    # But depc will not load, due to cyclical dep
    with pytest.raises(RpcError, match=r'Cannot meet required hook dependencies'):
        l2.rpc.plugin_start(plugin=dep_c)

    l1.rpc.plugin_start(plugin=dep_c)
    l1.daemon.wait_for_log(r"started.*dep_c.py")

    # Complaints about unknown plugin a, but nothing else
    assert l1.daemon.is_in_log("unknown plugin dep_a.py")
    assert not l1.daemon.is_in_log("unknown plugin (?!dep_a.py)")


def test_hook_dep_stable(node_factory):
    # Load in order A, D, E, B.
    # A says it has to be before B, D says it has to be before E.
    # It should load in the order specified.

    dep_a = os.path.join(os.path.dirname(__file__), 'plugins/dep_a.py')
    dep_b = os.path.join(os.path.dirname(__file__), 'plugins/dep_b.py')
    dep_d = os.path.join(os.path.dirname(__file__), 'plugins/dep_d.py')
    dep_e = os.path.join(os.path.dirname(__file__), 'plugins/dep_e.py')
    l1, l2 = node_factory.line_graph(2, opts=[{},
                                              {'plugin': [dep_a, dep_d, dep_e, dep_b]}])

    # dep_a mentions deb_c, but nothing else should be unknown.
    # (Could be already past)
    l2.daemon.logsearch_start = 0
    l2.daemon.wait_for_log("unknown plugin dep_c.py")
    assert not l2.daemon.is_in_log("unknown plugin (?!|dep_c.py)")

    l1.pay(l2, 100000)
    # They must be called in this order!
    l2.daemon.wait_for_log(r"dep_a.py: htlc_accepted called")
    l2.daemon.wait_for_log(r"dep_d.py: htlc_accepted called")
    l2.daemon.wait_for_log(r"dep_e.py: htlc_accepted called")
    l2.daemon.wait_for_log(r"dep_b.py: htlc_accepted called")


def test_htlc_accepted_hook_failonion(node_factory):
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/htlc_accepted-failonion.py')
    l1, l2 = node_factory.line_graph(2, opts=[{}, {'plugin': plugin}])

    # an invalid onion
    l2.rpc.setfailonion('0' * (292 * 2))
    inv = l2.rpc.invoice(42, 'failonion000', '')['bolt11']
    with pytest.raises(RpcError):
        l1.rpc.xpay(inv)


@pytest.mark.slow_test  # VALGRIND running generally too slow to trigger race we need.
def test_hook_in_use(node_factory):
    """If a hook is in use when we add a plugin to it, we have to defer"""
    dep_a = os.path.join(os.path.dirname(__file__), 'plugins/dep_a.py')
    dep_b = os.path.join(os.path.dirname(__file__), 'plugins/dep_b.py')

    l1, l2 = node_factory.line_graph(2, opts=[{}, {'plugin': [dep_a]}])

    NUM_ITERATIONS = 10

    invs = [l2.rpc.invoice(1, f'test_hook_in_use{i}', 'test_hook_in_use') for i in range(NUM_ITERATIONS)]

    route = [{'amount_msat': 1,
              'id': l2.info['id'],
              'delay': 20,
              'channel': l1.get_channel_scid(l2)}]

    for i in range(NUM_ITERATIONS):
        l1.rpc.sendpay(route,
                       amount_msat=1,
                       payment_hash=invs[i]['payment_hash'],
                       payment_secret=invs[i]['payment_secret'])
        if i % 2 == 1:
            l1.rpc.waitsendpay(payment_hash=invs[i - 1]['payment_hash'])
            l1.rpc.waitsendpay(payment_hash=invs[i]['payment_hash'])
        else:
            l2.rpc.plugin_start(plugin=dep_b)
            l2.rpc.plugin_stop(plugin=dep_b)

    # We should have deferred hook update at least once!
    l2.daemon.wait_for_log("UNUSUAL plugin-dep_b.py: Deferring registration of hook htlc_accepted until it's not in use.")
    l2.daemon.wait_for_log("UNUSUAL lightningd: Updating hooks for htlc_accepted now usage is done.")


def test_htlc_accepted_hook_fwdto(node_factory):
    plugin = os.path.join(os.path.dirname(__file__), 'plugins/htlc_accepted-fwdto.py')
    l1, l2, l3 = node_factory.line_graph(3, opts=[{}, {'plugin': plugin}, {}], wait_for_announce=True)

    # Add some balance
    l1.rpc.xpay(l2.rpc.invoice(10**9 // 2, 'balance', '')['bolt11'])
    wait_for(lambda: only_one(l1.rpc.listpeerchannels()['channels'])['htlcs'] == [])

    # make it forward back down same channel.
    l2.rpc.setfwdto(only_one(l1.rpc.listpeerchannels()['channels'])['channel_id'])
    inv = l3.rpc.invoice(42, 'fwdto', '')['bolt11']
    with pytest.raises(RpcError, match=r"Unexpected error \(invalid_onion_hmac\) from intermediate node: disabling the invoice's route hint"):
        l1.rpc.xpay(inv)

    assert l2.rpc.listforwards()['forwards'][0]['out_channel'] == only_one(l1.rpc.listpeerchannels()['channels'])['short_channel_id']


def test_dynamic_args(node_factory):
    plugin_path = os.path.join(os.getcwd(), 'contrib/plugins/helloworld.py')

    l1 = node_factory.get_node()
    l1.rpc.plugin_start(plugin_path, greeting='Test arg parsing')

    assert l1.rpc.call("hello") == "Test arg parsing world"
    assert l1.rpc.listconfigs('greeting')['configs']['greeting']['value_str'] == 'Test arg parsing'
    assert l1.rpc.listconfigs('greeting')['configs']['greeting']['plugin'] == plugin_path

    l1.rpc.plugin_stop(plugin_path)
    assert 'greeting' not in l1.rpc.listconfigs()['configs']


def test_dynamic_args_options_array(node_factory):
    """plugin start accepts options as an explicit array, matching the schema."""
    plugin_path = os.path.join(os.getcwd(), "tests/plugins/dynamic_option.py")

    l1 = node_factory.get_node()

    # Positionally, an options array is a valid 3rd argument, covering every
    # option type: string, int, bool and flag (which has no '=').
    l1.rpc.call(
        "plugin",
        [
            "start",
            plugin_path,
            [
                "test-dynamic-config=Test options array",
                "test-dynamic-int=42",
                "test-dynamic-bool=false",
                "test-dynamic-flag",
            ],
        ],
    )
    assert l1.rpc.dynamic_option_report() == {
        "test-dynamic-config": "Test options array",
        "test-dynamic-int": 42,
        "test-dynamic-bool": False,
        "test-dynamic-flag": True,
    }
    l1.rpc.plugin_stop(plugin_path)

    l1.rpc.call(
        "plugin",
        {
            "subcommand": "start",
            "plugin": plugin_path,
            "options": [
                "test-dynamic-config=Test options array",
                "test-dynamic-int=42",
                "test-dynamic-bool=false",
                "test-dynamic-flag",
            ],
        },
    )
    assert l1.rpc.dynamic_option_report() == {
        "test-dynamic-config": "Test options array",
        "test-dynamic-int": 42,
        "test-dynamic-bool": False,
        "test-dynamic-flag": True,
    }
    l1.rpc.plugin_stop(plugin_path)

    l1.rpc.call(
        "plugin",
        {
            "subcommand": "start",
            "plugin": plugin_path,
            "test-dynamic-config": "Test options array",
            "test-dynamic-int": 42,
            "test-dynamic-bool": False,
            "test-dynamic-flag": None,
        },
    )
    assert l1.rpc.dynamic_option_report() == {
        "test-dynamic-config": "Test options array",
        "test-dynamic-int": 42,
        "test-dynamic-bool": False,
        "test-dynamic-flag": None,
    }
    l1.rpc.plugin_stop(plugin_path)

    # Entries must be strings, not e.g. numbers.
    with pytest.raises(RpcError, match="options array entries must be strings"):
        l1.rpc.call("plugin", ["start", plugin_path, [42]])

    # ...but any trailing positional args are ambiguous, so must be rejected.
    with pytest.raises(RpcError, match="Extra parameters must be in object"):
        l1.rpc.call(
            "plugin",
            [
                "start",
                plugin_path,
                ["test-dynamic-config=Test options array"],
                "test-dynamic-config=yikes",
            ],
        )

    # The same applies if there is no options array at all.
    with pytest.raises(RpcError, match="Extra parameters must be in object"):
        l1.rpc.call("plugin", ["start", plugin_path, None, "test-dynamic-config=yikes"])

    # ...and flattened keyword options cannot be mixed with an options array.
    with pytest.raises(RpcError, match="Cannot mix"):
        l1.rpc.call(
            "plugin",
            {
                "subcommand": "start",
                "plugin": plugin_path,
                "options": ["test-dynamic-config=Test options array"],
                "test-dynamic-config": "yikes",
            },
        )


def test_pyln_request_notify(node_factory):
    """Test that pyln-client plugins can send notifications.
    """
    plugin_path = os.path.join(
        os.path.dirname(__file__), 'plugins/countdown.py'
    )
    l1 = node_factory.get_node(options={'plugin': plugin_path})
    notifications = []

    def n(*args, message, **kwargs):
        print("Got a notification:", message)
        notifications.append(message)

    with l1.rpc.notify(n):
        l1.rpc.countdown(10)

    expected = ['{}/10'.format(i) for i in range(10)]
    assert expected == notifications

    # Calling without the context manager we should not get any notifications
    notifications = []
    l1.rpc.countdown(10)
    assert notifications == []


def test_self_disable(node_factory):
    """Test that plugin can disable itself without penalty.
    """
    # This disables in response to getmanifest.
    p1 = os.path.join(
        os.path.dirname(__file__), 'plugins/test_selfdisable_after_getmanifest'
    )
    # This disables in response to init.
    p2 = os.path.join(os.getcwd(), "tests/plugins/test_libplugin")

    pydisable = os.path.join(
        os.path.dirname(__file__), 'plugins/selfdisable.py'
    )
    l1 = node_factory.get_node(options={'important-plugin': [p1, p2],
                                        'plugin': pydisable,
                                        'selfdisable': None})

    # Could happen before it gets set up.
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_logs(['test_selfdisable_after_getmanifest: .* disabled itself: Self-disable test after getmanifest',
                             'test_libplugin: .* disabled itself at init: Disabled via selfdisable option',
                             'selfdisable.py: .* disabled itself at init: init saying disable'])

    assert p1 not in [p['name'] for p in l1.rpc.plugin_list()['plugins']]
    assert p2 not in [p['name'] for p in l1.rpc.plugin_list()['plugins']]
    assert pydisable not in [p['name'] for p in l1.rpc.plugin_list()['plugins']]

    # Also works with dynamic load attempts
    with pytest.raises(RpcError, match="Self-disable test after getmanifest"):
        l1.rpc.plugin_start(p1)

    # Also works with dynamic load attempts
    with pytest.raises(RpcError, match="Disabled via selfdisable option"):
        l1.rpc.plugin_start(p2, selfdisable=True)

    with pytest.raises(RpcError, match="init saying disable"):
        l1.rpc.plugin_start(pydisable)

    with pytest.raises(RpcError, match="init saying disable"):
        l1.rpc.plugin_start(pydisable, **{"dummy-option": True})


def test_restart_on_update(node_factory):
    """Tests if plugin rescan restarts modified plugins
    """
    # we need to write plugin content dynamically
    content = """#!/usr/bin/env python3
from pyln.client import Plugin
import time
plugin = Plugin()
@plugin.init()
def init(options, configuration, plugin):
    plugin.log("test_restart_on_update %s")
plugin.run()
    """

    # get a node that is not started so we can put a plugin in its lightning_dir
    l1 = node_factory.get_node(start=False)
    if "dev-no-plugin-checksum" in l1.daemon.opts:
        del l1.daemon.opts["dev-no-plugin-checksum"]

    lndir = l1.daemon.lightning_dir

    # write hello world plugin to lndir/plugins
    os.makedirs(os.path.join(lndir, 'plugins'), exist_ok=True)
    path = os.path.join(lndir, 'plugins', 'test_restart_on_update.py')
    with open(path, 'w+') as file:
        file.write(content % "1")
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    # now fire up the node and wait for the plugin to print hello
    l1.daemon.start()
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log(r"test_restart_on_update 1")

    # a rescan should not yet reload the plugin on the same file
    l1.rpc.plugin_rescan()
    assert not l1.daemon.is_in_log(r"Plugin changed, needs restart.")

    # modify the file
    with open(path, 'w+') as file:
        file.write(content % "2")
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    # rescan and check
    l1.rpc.plugin_rescan()
    l1.daemon.wait_for_log(r"Plugin changed, needs restart.")
    l1.daemon.wait_for_log(r"test_restart_on_update 2")
    l1.stop()


def test_plugin_shutdown(node_factory):
    """test 'shutdown' notifications, via `plugin stop` or via `stop`"""

    p = os.path.join(os.getcwd(), "tests/plugins/test_libplugin")
    p2 = os.path.join(os.getcwd(), 'tests/plugins/misc_notifications.py')
    l1 = node_factory.get_node(options={'plugin': [p, p2]})

    l1.rpc.plugin_stop(p)
    l1.daemon.wait_for_log(r"test_libplugin: shutdown called")
    # FIXME: clean this up!
    l1.daemon.wait_for_log(r"test_libplugin: Killing plugin: exited during normal operation")

    # Via `plugin stop` it can make RPC calls before it (self-)terminates
    l1.rpc.plugin_stop(p2)
    l1.daemon.wait_for_log(r'misc_notifications.py: via plugin stop, datastore success')
    l1.rpc.plugin_start(p2)

    # Now try timeout via `plugin stop`
    l1.rpc.plugin_start(p, dont_shutdown=True)
    l1.rpc.plugin_stop(p)
    l1.daemon.wait_for_log(r"test_libplugin: shutdown called")
    l1.daemon.wait_for_log(r"test_libplugin: Timeout on shutdown: killing anyway")

    # Now, should also shutdown or timeout on finish, RPC calls then fail with error code -5
    l1.rpc.plugin_start(p, dont_shutdown=True)
    l1.rpc.stop()
    l1.daemon.wait_for_logs(['test_libplugin: shutdown called',
                             'misc_notifications.py: .* Connection refused',
                             'test_libplugin: failed to self-terminate in time, killing.'])


@unittest.skipIf(VALGRIND, "Under valgrind, restarting l2 takes longer than the 30 second plugin shutdown wait")
def test_shutdown_peer_reconnect(node_factory, bitcoind, executor):
    """A peer can reconnect while lightningd waits for plugins to exit, and
    make it fail the channel.  lightningd must not ask bcli to broadcast the
    close once bcli has exited: it broadcasts it on restart."""
    l1, l2 = node_factory.line_graph(2, opts={'may_reconnect': True,
                                              'dev-fast-reconnect': None})

    # l2 forgets the channel, so it answers l1's reestablish with an error.
    l1.stop()
    l2.rpc.dev_forget_channel(l1.info['id'], force=True)
    l2.stop()

    # This plugin doesn't exit when asked to, so shutdown waits up to 30
    # seconds for it, long after bcli has exited.
    l1.daemon.opts['plugin'] = os.path.join(os.getcwd(), "tests/plugins/test_libplugin")
    l1.daemon.opts['dont_shutdown'] = None
    l1.start()
    line = l1.daemon.is_in_log(r'started\([0-9]*\).*test_libplugin')
    plugin_pid = int(re.search(r'started\(([0-9]*)\)', line).group(1))
    # l2 is down, so l1 keeps trying to reconnect.
    l1.daemon.wait_for_log('Failed connected out')

    stop = executor.submit(l1.stop, timeout=TIMEOUT)
    l1.daemon.wait_for_log('plugin-bcli: Killing plugin: exited during normal operation')
    l2.start()

    # l1 reconnects, gets l2's error and fails the channel.
    l1.daemon.wait_for_log('State changed from CHANNELD_NORMAL to AWAITING_UNILATERAL')
    line = l1.daemon.wait_for_log('Broadcasting txid')
    txid = re.search(r'Broadcasting txid ([0-9a-f]{64})', line).group(1)
    # It doesn't send the close to bcli, which has exited.
    l1.daemon.wait_for_log('Shutting down: not sending sendrawtransaction')

    # Don't wait out the 30 seconds: once the plugin is gone, l1 exits
    # cleanly.
    os.kill(plugin_pid, signal.SIGKILL)
    stop.result(TIMEOUT)
    assert txid not in bitcoind.rpc.getrawmempool()

    # It broadcasts the close on restart.
    del l1.daemon.opts['dont_shutdown']
    l1.start()
    wait_for(lambda: txid in bitcoind.rpc.getrawmempool())


def test_commando(node_factory, executor):
    l1, l2 = node_factory.line_graph(2, fundchannel=False,
                                     opts={'log-level': 'io'})

    rune = l1.rpc.createrune()['rune']

    # Bad rune fails
    with pytest.raises(RpcError, match="Not authorized: Not derived from master"):
        l2.rpc.call(method='commando',
                    payload={'peer_id': l1.info['id'],
                             'rune': 'VXY4AAkrPyH2vzSvOHnI7PDVfS6O04bRQLUCIUFJD5Y9NjQmbWV0aG9kPWludm9pY2UmcmF0ZT0yMZ==',
                             'method': 'listpeers'})

    # This works
    res = l2.rpc.call(method='commando',
                      payload={'peer_id': l1.info['id'],
                               'rune': rune,
                               'method': 'listpeers'})
    assert len(res['peers']) == 1
    assert res['peers'][0]['id'] == l2.info['id']

    # Check JSON id is as expected (unfortunately pytest does not use a reliable name
    # for itself: with -k it calls itself `-c` here, instead of `pytest`).
    l2.daemon.wait_for_log(r'plugin-commando: [^:/]*:commando#[0-9]*/cln:commando#[0-9]*\[OUT\]')
    l1.daemon.wait_for_log(r'jsonrpc#[0-9]*: "[^:/]*:commando#[0-9]*/cln:commando#[0-9]*/commando:listpeers#[0-9]*"\[IN\]')

    res = l2.rpc.call(method='commando',
                      payload={'peer_id': l1.info['id'],
                               'rune': rune,
                               'method': 'listpeers',
                               'params': {'id': l2.info['id']}})
    assert len(res['peers']) == 1
    assert res['peers'][0]['id'] == l2.info['id']

    # Filter test
    res = l2.rpc.call(method='commando',
                      payload={'peer_id': l1.info['id'],
                               'rune': rune,
                               'method': 'listpeers',
                               'filter': {'peers': [{'id': True}]}})
    assert res == {'peers': [{'id': l2.info['id']}]}

    with pytest.raises(RpcError, match='missing required parameter'):
        l2.rpc.call(method='commando',
                    payload={'peer_id': l1.info['id'],
                             'rune': rune,
                             'method': 'withdraw'})

    with pytest.raises(RpcError, match='unknown parameter: foobar'):
        l2.rpc.call(method='commando',
                    payload={'peer_id': l1.info['id'],
                             'method': 'invoice',
                             'rune': rune,
                             'params': {'foobar': 1}})

    ret = l2.rpc.call(method='commando',
                      payload={'peer_id': l1.info['id'],
                               'rune': rune,
                               'method': 'ping',
                               'params': {'id': l2.info['id']}})
    assert 'totlen' in ret

    # Now, reply will go over a multiple messages!
    l1.rpc.datastore(key='bigstring', string='X' * 100000)
    ret = l2.rpc.call(method='commando',
                      payload={'peer_id': l1.info['id'],
                               'rune': rune,
                               'method': 'listdatastore',
                               'params': {'key': 'bigstring'}})

    assert len(json.dumps(ret)) > 65535

    # Command will go over multiple messages.
    ret = l2.rpc.call(method='commando',
                      payload={'peer_id': l1.info['id'],
                               'rune': rune,
                               'method': 'invoice',
                               'params': {'amount_msat': 'any',
                                          'label': 'label',
                                          'description': 'A' * 200000,
                                          'deschashonly': True}})

    assert 'bolt11' in ret

    # This will fail, will include data.
    with pytest.raises(RpcError, match='No connection to first peer found') as exc_info:
        l2.rpc.call(method='commando',
                    payload={'peer_id': l1.info['id'],
                             'rune': rune,
                             'method': 'sendpay',
                             'params': {'route': [{'amount_msat': 1000,
                                                   'id': l1.info['id'],
                                                   'delay': 12,
                                                   'channel': '1x2x3'}],
                                        'payment_hash': '00' * 32}})
    assert exc_info.value.error['data']['erring_index'] == 0


@pytest.mark.slow_test
@pytest.mark.xdist_group("heavy")
def test_commando_stress(node_factory, executor):
    """Stress test to slam commando with many large queries"""
    nodes = node_factory.get_nodes(5, opts=[{'broken_log': 'Throttling incoming peer'}, {}, {}, {}, {}])

    rune = nodes[0].rpc.createrune()['rune']
    for n in nodes[1:]:
        n.connect(nodes[0])

    futs = []
    for i in range(1000):
        node = random.choice(nodes[1:])
        futs.append(executor.submit(node.rpc.call, method='commando',
                                    payload={'peer_id': nodes[0].info['id'],
                                             'rune': rune,
                                             'method': 'invoice',
                                             'params': {'amount_msat': 'any',
                                                        'label': 'label{}'.format(i),
                                                        'description': 'A' * 200000,
                                                        'deschashonly': True}}))
    discards = 0
    for f in futs:
        try:
            f.result(TIMEOUT)
        except RpcError as e:
            assert(e.error['code'] == 0x4c50)
            assert(e.error['message'] == "Invalid JSON")
            discards += 1

    # Should have at least one discard msg from each failure (we can have
    # more, if they kept replacing each other, as happens!)
    if discards > 0:
        nodes[0].daemon.wait_for_logs([r"New cmd from .*, replacing old"] * discards)
    else:
        assert not nodes[0].daemon.is_in_log(r"New cmd from .*, replacing old")


def test_autoclean(node_factory):
    l1, l2, l3 = node_factory.line_graph(3, opts={'may_reconnect': True},
                                         wait_for_announce=True)

    # Under valgrind in CI, it can 50 seconds between creating invoice
    # and restarting.
    if VALGRIND:
        short_timeout = 10
        longer_timeout = 60
        cycle = 10
    else:
        short_timeout = 3
        longer_timeout = 12
        cycle = 2

    assert l3.rpc.autoclean_status('expiredinvoices')['autoclean']['expiredinvoices']['enabled'] is False
    l3.rpc.invoice(amount_msat=12300, label='inv1', description='description1', expiry=short_timeout)
    l3.rpc.invoice(amount_msat=12300, label='inv2', description='description2', expiry=longer_timeout)
    l3.rpc.invoice(amount_msat=12300, label='inv3', description='description3', expiry=longer_timeout)
    inv4 = l3.rpc.invoice(amount_msat=12300, label='inv4', description='description4', expiry=2000)
    inv5 = l3.rpc.invoice(amount_msat=12300, label='inv5', description='description5', expiry=2000)

    # It must be an integer!
    with pytest.raises(RpcError, match=r'is not a number'):
        l3.rpc.setconfig('autoclean-expiredinvoices-age', 'xxx')

    # check gives the same answer.
    with pytest.raises(RpcError, match=r'is not a number'):
        l3.rpc.check('setconfig', config='autoclean-expiredinvoices-age', val='xxx')

    # check does not actually set!
    l3.rpc.check('setconfig', config='autoclean-expiredinvoices-age', val=2) == {'command_to_check': 'setconfig'}
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['enabled'] is False

    l3.rpc.setconfig('autoclean-expiredinvoices-age', 2)
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['enabled'] is True
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['age'] == 2

    # Both should still be there.
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['cleaned'] == 0
    assert len(l3.rpc.listinvoices('inv1')['invoices']) == 1
    assert len(l3.rpc.listinvoices('inv2')['invoices']) == 1
    assert l3.rpc.listinvoices('inv1')['invoices'][0]['description'] == 'description1'

    l3.rpc.setconfig('autoclean-cycle', cycle)

    # It will always go unpaid->expired->deleted, but we might miss it!
    was_expired = False
    while True:
        # Is it deleted yet?
        invs = l3.rpc.listinvoices('inv1')['invoices']
        if invs == []:
            break
        if was_expired:
            assert only_one(invs)['status'] == 'expired'
        else:
            if only_one(invs)['status'] == 'expired':
                was_expired = True
            else:
                assert only_one(invs)['status'] == 'unpaid'
        time.sleep(0.2)

    # We can actually race between the delete and this being updated!
    wait_for(lambda: l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['cleaned'] == 1)

    # Keeps settings across restarts
    l3.restart()

    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['enabled'] is True
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['age'] == 2
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['cleaned'] == 1

    # Disabling works
    l3.rpc.setconfig('autoclean-expiredinvoices-age', 0)
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['enabled'] is False
    assert 'age' not in l3.rpc.autoclean_status()['autoclean']['expiredinvoices']

    # Same with inv2/3
    wait_for(lambda: only_one(l3.rpc.listinvoices('inv2')['invoices'])['status'] == 'expired')
    wait_for(lambda: only_one(l3.rpc.listinvoices('inv3')['invoices'])['status'] == 'expired')

    # Give it time to notice (wait more than two autoclean cycles)
    time.sleep(cycle * 2 + 1)

    # They're still there!
    assert l3.rpc.listinvoices('inv2')['invoices'] != []
    assert l3.rpc.listinvoices('inv3')['invoices'] != []

    # Restart keeps it disabled.
    l3.restart()
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['enabled'] is False
    assert 'age' not in l3.rpc.autoclean_status()['autoclean']['expiredinvoices']

    # Now enable: they will get autocleaned
    l3.rpc.setconfig('autoclean-expiredinvoices-age', 2)
    wait_for(lambda: len(l3.rpc.listinvoices()['invoices']) == 2)
    wait_for(lambda: l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['cleaned'] == 3)

    # Reconnect, l1 pays invoice, we test paid expiry.
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    l1.rpc.xpay(inv4['bolt11'])

    # We manually delete inv5 so we can have l1 fail a payment.
    l3.rpc.delinvoice('inv5', 'unpaid')
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice: incorrect_or_unknown_payment_details"):
        l1.rpc.xpay(inv5['bolt11'])

    assert l3.rpc.autoclean_status()['autoclean']['paidinvoices']['enabled'] is False
    assert l3.rpc.autoclean_status()['autoclean']['paidinvoices']['cleaned'] == 0
    l3.rpc.setconfig('autoclean-paidinvoices-age', 1)
    assert l3.rpc.autoclean_status()['autoclean']['paidinvoices']['enabled'] is True

    wait_for(lambda: l3.rpc.listinvoices()['invoices'] == [])
    assert l3.rpc.autoclean_status()['autoclean']['expiredinvoices']['cleaned'] == 3
    wait_for(lambda: l3.rpc.autoclean_status()['autoclean']['paidinvoices']['cleaned'] == 1)

    assert only_one(l1.rpc.listpays(inv5['bolt11'])['pays'])['status'] == 'failed'
    assert only_one(l1.rpc.listpays(inv4['bolt11'])['pays'])['status'] == 'complete'
    l1.rpc.setconfig('autoclean-failedpays-age', 1)
    l1.rpc.setconfig('autoclean-cycle', cycle)

    wait_for(lambda: l1.rpc.listpays(inv5['bolt11'])['pays'] == [])
    wait_for(lambda: l1.rpc.autoclean_status()['autoclean']['failedpays']['cleaned'] == 1)
    assert l1.rpc.autoclean_status()['autoclean']['succeededpays']['cleaned'] == 0

    l1.rpc.setconfig('autoclean-succeededpays-age', 2)
    wait_for(lambda: l1.rpc.listpays(inv4['bolt11'])['pays'] == [])
    assert l1.rpc.listsendpays() == {'payments': []}

    # Now, we should have 1 failed forward, 1 success.
    assert len(l2.rpc.listforwards(status='failed')['forwards']) == 1
    assert len(l2.rpc.listforwards(status='settled')['forwards']) == 1
    assert len(l2.rpc.listforwards()['forwards']) == 2

    # Clean failed ones.
    l2.rpc.setconfig('autoclean-cycle', cycle)
    l2.rpc.setconfig('autoclean-failedforwards-age', 2)
    wait_for(lambda: l2.rpc.listforwards(status='failed')['forwards'] == [])

    assert len(l2.rpc.listforwards(status='settled')['forwards']) == 1
    wait_for(lambda: l2.rpc.autoclean_status()['autoclean']['failedforwards']['cleaned'] == 1)
    assert l2.rpc.autoclean_status()['autoclean']['succeededforwards']['cleaned'] == 0

    amt_before = l2.rpc.getinfo()['fees_collected_msat']

    # Clean succeeded ones
    l2.rpc.setconfig('autoclean-succeededforwards-age', 2)
    wait_for(lambda: l2.rpc.listforwards(status='settled')['forwards'] == [])
    assert l2.rpc.listforwards() == {'forwards': []}
    assert l2.rpc.autoclean_status()['autoclean']['failedforwards']['cleaned'] == 1
    wait_for(lambda: l2.rpc.autoclean_status()['autoclean']['succeededforwards']['cleaned'] == 1)

    # We still see correct total in getinfo!
    assert l2.rpc.getinfo()['fees_collected_msat'] == amt_before

    # Clean network events.
    nevents = l2.rpc.listnetworkevents()['networkevents']
    # At least two connects, one disconnect.  Maybe pings.
    assert len(nevents) >= 3
    l2.rpc.setconfig('autoclean-networkevents-age', 1)

    # A ping happens each 15-45 seconds, so this should work.
    wait_for(lambda: l2.rpc.listnetworkevents()['networkevents'] == [])


def test_autoclean_timer_crash(node_factory):
    """Running two autocleans at once crashed timer code"""
    l1 = node_factory.get_node(options={'autoclean-cycle': 1,
                                        'autoclean-failedforwards-age': 31536000,
                                        'autoclean-expiredinvoices-age': 31536000})
    time.sleep(4)
    l1.rpc.getinfo()


def test_autoclean_once(node_factory):
    l1, l2, l3 = node_factory.line_graph(3, opts={'may_reconnect': True},
                                         wait_for_announce=True)

    l3.rpc.invoice(amount_msat=12300, label='inv1', description='description1', expiry=1)
    inv2 = l3.rpc.invoice(amount_msat=12300, label='inv2', description='description4')
    inv3 = l3.rpc.invoice(amount_msat=12300, label='inv3', description='description5')

    l1.rpc.xpay(inv2['bolt11'])
    l3.rpc.delinvoice('inv3', 'unpaid')
    with pytest.raises(RpcError, match="Destination said it doesn't know invoice: incorrect_or_unknown_payment_details"):
        l1.rpc.xpay(inv3['bolt11'])

    # Default status
    default_status = {'autoclean': {'failedpays': {'enabled': False,
                                                   'cleaned': 0},
                                    'succeededpays': {'enabled': False,
                                                      'cleaned': 0},
                                    'failedforwards': {'enabled': False,
                                                       'cleaned': 0},
                                    'succeededforwards': {'enabled': False,
                                                          'cleaned': 0},
                                    'expiredinvoices': {'enabled': False,
                                                        'cleaned': 0},
                                    'paidinvoices': {'enabled': False,
                                                     'cleaned': 0},
                                    'networkevents': {'enabled': True,
                                                      'age': 2592000,
                                                      'cleaned': 0}}}
    expected = [copy.deepcopy(default_status) for _ in (l1, l2, l3)]
    for i, node in enumerate([l1, l2, l3]):
        assert node.rpc.autoclean_status() == expected[i]

    # Make sure > 1 second old!
    time.sleep(2)
    assert (l1.rpc.autoclean_once('failedpays', 1)
            == {'autoclean': {'failedpays': {'cleaned': 1, 'uncleaned': 0}}})

    assert (l1.rpc.autoclean_once('succeededpays', 1)
            == {'autoclean': {'succeededpays': {'cleaned': 1, 'uncleaned': 0}}})
    expected[0]['autoclean']['failedpays']['cleaned'] = 1
    expected[0]['autoclean']['succeededpays']['cleaned'] = 1
    assert l1.rpc.autoclean_status() == expected[0]

    assert (l2.rpc.autoclean_once('failedforwards', 1)
            == {'autoclean': {'failedforwards': {'cleaned': 1, 'uncleaned': 0}}})
    expected[1]['autoclean']['failedforwards']['cleaned'] = 1
    assert l2.rpc.autoclean_status() == expected[1]

    assert (l2.rpc.autoclean_once('succeededforwards', 1)
            == {'autoclean': {'succeededforwards': {'cleaned': 1, 'uncleaned': 0}}})
    expected[1]['autoclean']['succeededforwards']['cleaned'] = 1
    assert l2.rpc.autoclean_status() == expected[1]

    assert (l3.rpc.autoclean_once('expiredinvoices', 1)
            == {'autoclean': {'expiredinvoices': {'cleaned': 1, 'uncleaned': 0}}})
    expected[2]['autoclean']['expiredinvoices']['cleaned'] = 1
    assert l3.rpc.autoclean_status() == expected[2]

    assert (l3.rpc.autoclean_once('paidinvoices', 1)
            == {'autoclean': {'paidinvoices': {'cleaned': 1, 'uncleaned': 0}}})
    expected[2]['autoclean']['paidinvoices']['cleaned'] = 1
    assert l3.rpc.autoclean_status() == expected[2]


def test_autoclean_once_zero_age(node_factory):
    """age is documented as non-zero: 0 would clean every entry"""
    l1 = node_factory.get_node()

    with pytest.raises(RpcError, match='age: Must be non-zero'):
        l1.rpc.autoclean_once('failedpays', 0)


def test_block_added_notifications(node_factory, bitcoind):
    """Test if a plugin gets notifications when a new block is found"""
    base = bitcoind.rpc.getblockchaininfo()["blocks"]

    def make_setup():
        blocks_catched = []

        def setup(plugin):
            @plugin.init()
            def on_init(plugin, options, configuration, **kwargs):
                blocks_catched.clear()

            @plugin.subscribe("block_added")
            def notify_block_added(plugin, block_added, **kwargs):
                blocks_catched.append(block_added["height"])

            @plugin.method("blockscatched")
            def return_moves(plugin):
                return blocks_catched

        return setup

    l1 = node_factory.get_node(inline_plugin=make_setup())
    ret = l1.rpc.call("blockscatched")
    assert len(ret) == 1 and ret[0] == base + 0

    bitcoind.generate_block(2)
    sync_blockheight(bitcoind, [l1])
    ret = l1.rpc.call("blockscatched")
    assert len(ret) == 3 and ret[0] == base + 0 and ret[2] == base + 2

    l2 = node_factory.get_node(inline_plugin=make_setup())
    ret = l2.rpc.call("blockscatched")
    assert len(ret) == 1 and ret[0] == base + 2

    l2.stop()
    next_l2_base = bitcoind.rpc.getblockchaininfo()["blocks"]

    bitcoind.generate_block(2)
    sync_blockheight(bitcoind, [l1])
    ret = l1.rpc.call("blockscatched")
    assert len(ret) == 5 and ret[4] == base + 4

    l2.start()
    sync_blockheight(bitcoind, [l2])
    ret = l2.rpc.call("blockscatched")
    assert len(ret) == 3 and ret[1] == next_l2_base + 1 and ret[2] == next_l2_base + 2


@unittest.skipIf(TEST_NETWORK != 'regtest', 'elementsd doesnt yet support PSBT features we need')
def test_sql(node_factory, bitcoind):
    opts = {'experimental-dual-fund': None,
            'dev-allow-localhost': None,
            'may_reconnect': True,
            'dev-no-reconnect': None}
    l2opts = {'lease-fee-basis': 50,
              'experimental-dual-fund': None,
              'lease-fee-base-sat': '2000msat',
              'channel-fee-max-base-msat': '500sat',
              'channel-fee-max-proportional-thousandths': 200,
              'dev-sqlfilename': 'sql.sqlite3',
              'may_reconnect': True,
              'dev-no-reconnect': None}
    l2opts.update(opts)
    l1, l2, l3 = node_factory.line_graph(3, wait_for_announce=True,
                                         opts=[opts, l2opts, opts])

    ret = l2.rpc.sql("SELECT * FROM forwards;")
    assert ret == {'rows': []}

    # Test that we correctly clean up subtables!
    assert len(l2.rpc.sql("SELECT * from peerchannels_features")['rows']) == len(l2.rpc.sql("SELECT * from peerchannels_features")['rows'])

    expected_schemas = {
        'channels': {
            'indices': [['short_channel_id']],
            'columns': [{'name': 'source',
                         'type': 'pubkey'},
                        {'name': 'destination',
                         'type': 'pubkey'},
                        {'name': 'short_channel_id',
                         'type': 'short_channel_id'},
                        {'name': 'direction',
                         'type': 'u32'},
                        {'name': 'public',
                         'type': 'boolean'},
                        {'name': 'amount_msat',
                         'type': 'msat'},
                        {'name': 'message_flags',
                         'type': 'u8'},
                        {'name': 'channel_flags',
                         'type': 'u8'},
                        {'name': 'active',
                         'type': 'boolean'},
                        {'name': 'last_update',
                         'type': 'u32'},
                        {'name': 'base_fee_millisatoshi',
                         'type': 'u32'},
                        {'name': 'fee_per_millionth',
                         'type': 'u32'},
                        {'name': 'delay',
                         'type': 'u32'},
                        {'name': 'htlc_minimum_msat',
                         'type': 'msat'},
                        {'name': 'htlc_maximum_msat',
                         'type': 'msat'},
                        {'name': 'features',
                         'type': 'hex'}]},
        'closedchannels': {
            'columns': [{'name': 'peer_id',
                         'type': 'pubkey'},
                        {'name': 'channel_id',
                         'type': 'hash'},
                        {'name': 'short_channel_id',
                         'type': 'short_channel_id'},
                        {'name': 'alias_local',
                         'type': 'short_channel_id'},
                        {'name': 'alias_remote',
                         'type': 'short_channel_id'},
                        {'name': 'opener',
                         'type': 'string'},
                        {'name': 'closer',
                         'type': 'string'},
                        {'name': 'private',
                         'type': 'boolean'},
                        {'name': 'total_local_commitments',
                         'type': 'u64'},
                        {'name': 'total_remote_commitments',
                         'type': 'u64'},
                        {'name': 'total_htlcs_sent',
                         'type': 'u64'},
                        {'name': 'funding_txid',
                         'type': 'txid'},
                        {'name': 'funding_outnum',
                         'type': 'u32'},
                        {'name': 'funding_psbt',
                         'type': 'string'},
                        {'name': 'funding_withheld',
                         'type': 'boolean'},
                        {'name': 'leased',
                         'type': 'boolean'},
                        {'name': 'funding_fee_paid_msat',
                         'type': 'msat'},
                        {'name': 'funding_fee_rcvd_msat',
                         'type': 'msat'},
                        {'name': 'funding_pushed_msat',
                         'type': 'msat'},
                        {'name': 'total_msat',
                         'type': 'msat'},
                        {'name': 'final_to_us_msat',
                         'type': 'msat'},
                        {'name': 'min_to_us_msat',
                         'type': 'msat'},
                        {'name': 'max_to_us_msat',
                         'type': 'msat'},
                        {'name': 'last_commitment_txid',
                         'type': 'txid'},
                        {'name': 'last_commitment_fee_msat',
                         'type': 'msat'},
                        {'name': 'close_cause',
                         'type': 'string'},
                        {'name': 'last_stable_connection',
                         'type': 'u64'}]},
        'closedchannels_channel_type_bits': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'bits',
                         'type': 'u64'}]},
        'closedchannels_channel_type_names': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'names',
                         'type': 'string'}]},
        'nodes': {
            'indices': [['nodeid']],
            'columns': [{'name': 'nodeid',
                         'type': 'pubkey'},
                        {'name': 'last_timestamp',
                         'type': 'u32'},
                        {'name': 'alias',
                         'type': 'string'},
                        {'name': 'color',
                         'type': 'hex'},
                        {'name': 'features',
                         'type': 'hex'},
                        {'name': 'option_will_fund_lease_fee_base_msat',
                         'type': 'msat'},
                        {'name': 'option_will_fund_lease_fee_basis',
                         'type': 'u32'},
                        {'name': 'option_will_fund_funding_weight',
                         'type': 'u32'},
                        {'name': 'option_will_fund_channel_fee_max_base_msat',
                         'type': 'msat'},
                        {'name': 'option_will_fund_channel_fee_max_proportional_thousandths',
                         'type': 'u32'},
                        {'name': 'option_will_fund_compact_lease',
                         'type': 'hex'},
                        ]},
        'nodes_addresses': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'type',
                         'type': 'string'},
                        {'name': 'port',
                         'type': 'u16'},
                        {'name': 'address',
                         'type': 'string'}]},
        'forwards': {
            'indices': [['in_channel', 'in_htlc_id']],
            'columns': [{'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'in_channel',
                         'type': 'short_channel_id'},
                        {'name': 'in_htlc_id',
                         'type': 'u64'},
                        {'name': 'in_msat',
                         'type': 'msat'},
                        {'name': 'status',
                         'type': 'string'},
                        {'name': 'received_time',
                         'type': 'number'},
                        {'name': 'out_channel',
                         'type': 'short_channel_id'},
                        {'name': 'out_htlc_id',
                         'type': 'u64'},
                        {'name': 'updated_index',
                         'type': 'u64'},
                        {'name': 'style',
                         'type': 'string'},
                        {'name': 'fee_msat',
                         'type': 'msat'},
                        {'name': 'out_msat',
                         'type': 'msat'},
                        {'name': 'resolved_time',
                         'type': 'number'},
                        {'name': 'failcode',
                         'type': 'u32'},
                        {'name': 'failreason',
                         'type': 'string'},
                        {'name': 'failure_reason',
                         'type': 'string'}]},
        'htlcs': {
            'indices': [['short_channel_id', 'id']],
            'columns': [{'name': 'short_channel_id',
                         'type': 'short_channel_id'},
                        {'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'updated_index',
                         'type': 'u64'},
                        {'name': 'id',
                         'type': 'u64'},
                        {'name': 'expiry',
                         'type': 'u32'},
                        {'name': 'amount_msat',
                         'type': 'msat'},
                        {'name': 'direction',
                         'type': 'string'},
                        {'name': 'payment_hash',
                         'type': 'hash'},
                        {'name': 'state',
                         'type': 'string'}]},
        'invoices': {
            'indices': [['payment_hash']],
            'columns': [{'name': 'label',
                         'type': 'string'},
                        {'name': 'description',
                         'type': 'string'},
                        {'name': 'payment_hash',
                         'type': 'hash'},
                        {'name': 'status',
                         'type': 'string'},
                        {'name': 'expires_at',
                         'type': 'u64'},
                        {'name': 'amount_msat',
                         'type': 'msat'},
                        {'name': 'bolt11',
                         'type': 'string'},
                        {'name': 'bolt12',
                         'type': 'string'},
                        {'name': 'local_offer_id',
                         'type': 'hex'},
                        {'name': 'invreq_payer_note',
                         'type': 'string'},
                        {'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'updated_index',
                         'type': 'u64'},
                        {'name': 'pay_index',
                         'type': 'u64'},
                        {'name': 'amount_received_msat',
                         'type': 'msat'},
                        {'name': 'paid_at',
                         'type': 'u64'},
                        {'name': 'paid_outpoint_txid',
                         'type': 'txid'},
                        {'name': 'paid_outpoint_outnum',
                         'type': 'u32'},
                        {'name': 'payment_preimage',
                         'type': 'secret'}]},
        'offers': {
            'indices': [['offer_id']],
            'columns': [{'name': 'offer_id',
                         'type': 'hex'},
                        {'name': 'active',
                         'type': 'boolean'},
                        {'name': 'single_use',
                         'type': 'boolean'},
                        {'name': 'force_paths',
                         'type': 'boolean'},
                        {'name': 'bolt12',
                         'type': 'string'},
                        {'name': 'description',
                         'type': 'string'},
                        {'name': 'used',
                         'type': 'boolean'},
                        {'name': 'label',
                         'type': 'string'}]},
        'peers': {
            'indices': [['id']],
            'columns': [{'name': 'id',
                         'type': 'pubkey'},
                        {'name': 'connected',
                         'type': 'boolean'},
                        {'name': 'num_channels',
                         'type': 'u32'},
                        {'name': 'remote_addr',
                         'type': 'string'},
                        {'name': 'features',
                         'type': 'hex'}]},
        'peers_netaddr': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'netaddr',
                         'type': 'string'}]},
        'sendpays': {
            'indices': [['payment_hash']],
            'columns': [{'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'id',
                         'type': 'u64'},
                        {'name': 'groupid',
                         'type': 'u64'},
                        {'name': 'partid',
                         'type': 'u64'},
                        {'name': 'payment_hash',
                         'type': 'hash'},
                        {'name': 'updated_index',
                         'type': 'u64'},
                        {'name': 'status',
                         'type': 'string'},
                        {'name': 'amount_msat',
                         'type': 'msat'},
                        {'name': 'destination',
                         'type': 'pubkey'},
                        {'name': 'created_at',
                         'type': 'u64'},
                        {'name': 'amount_sent_msat',
                         'type': 'msat'},
                        {'name': 'label',
                         'type': 'string'},
                        {'name': 'bolt11',
                         'type': 'string'},
                        {'name': 'description',
                         'type': 'string'},
                        {'name': 'bolt12',
                         'type': 'string'},
                        {'name': 'completed_at',
                         'type': 'u64'},
                        {'name': 'payment_preimage',
                         'type': 'secret'},
                        {'name': 'erroronion',
                         'type': 'hex'}]},
        'peerchannels': {
            'indices': [['peer_id']],
            'columns': [{'name': 'peer_id',
                         'type': 'pubkey'},
                        {'name': 'peer_connected',
                         'type': 'boolean'},
                        {'name': 'reestablished',
                         'type': 'boolean'},
                        {'name': 'state',
                         'type': 'string'},
                        {'name': 'scratch_txid',
                         'type': 'txid'},
                        {'name': 'local_htlc_minimum_msat',
                         'type': 'msat'},
                        {'name': 'local_htlc_maximum_msat',
                         'type': 'msat'},
                        {'name': 'local_cltv_expiry_delta',
                         'type': 'u32'},
                        {'name': 'local_fee_base_msat',
                         'type': 'msat'},
                        {'name': 'local_fee_proportional_millionths',
                         'type': 'u32'},
                        {'name': 'remote_htlc_minimum_msat',
                         'type': 'msat'},
                        {'name': 'remote_htlc_maximum_msat',
                         'type': 'msat'},
                        {'name': 'remote_cltv_expiry_delta',
                         'type': 'u32'},
                        {'name': 'remote_fee_base_msat',
                         'type': 'msat'},
                        {'name': 'remote_fee_proportional_millionths',
                         'type': 'u32'},
                        {'name': 'ignore_fee_limits',
                         'type': 'boolean'},
                        {'name': 'lost_state',
                         'type': 'boolean'},
                        {'name': 'feerate_perkw',
                         'type': 'u32'},
                        {'name': 'feerate_perkb',
                         'type': 'u32'},
                        {'name': 'owner',
                         'type': 'string'},
                        {'name': 'short_channel_id',
                         'type': 'short_channel_id'},
                        {'name': 'direction',
                         'type': 'u32'},
                        {'name': 'channel_id',
                         'type': 'hash'},
                        {'name': 'funding_txid',
                         'type': 'txid'},
                        {'name': 'funding_outnum',
                         'type': 'u32'},
                        {'name': 'initial_feerate',
                         'type': 'string'},
                        {'name': 'last_feerate',
                         'type': 'string'},
                        {'name': 'next_feerate',
                         'type': 'string'},
                        {'name': 'close_to',
                         'type': 'hex'},
                        {'name': 'private',
                         'type': 'boolean'},
                        {'name': 'opener',
                         'type': 'string'},
                        {'name': 'closer',
                         'type': 'string'},
                        {'name': 'funding_pushed_msat',
                         'type': 'msat'},
                        {'name': 'funding_local_funds_msat',
                         'type': 'msat'},
                        {'name': 'funding_remote_funds_msat',
                         'type': 'msat'},
                        {'name': 'funding_fee_paid_msat',
                         'type': 'msat'},
                        {'name': 'funding_fee_rcvd_msat',
                         'type': 'msat'},
                        {'name': 'funding_psbt',
                         'type': 'string'},
                        {'name': 'funding_withheld',
                         'type': 'boolean'},
                        {'name': 'to_us_msat',
                         'type': 'msat'},
                        {'name': 'min_to_us_msat',
                         'type': 'msat'},
                        {'name': 'max_to_us_msat',
                         'type': 'msat'},
                        {'name': 'total_msat',
                         'type': 'msat'},
                        {'name': 'fee_base_msat',
                         'type': 'msat'},
                        {'name': 'fee_proportional_millionths',
                         'type': 'u32'},
                        {'name': 'dust_limit_msat',
                         'type': 'msat'},
                        {'name': 'their_max_htlc_value_in_flight_msat',
                         'type': 'msat'},
                        {'name': 'our_max_htlc_value_in_flight_msat',
                         'type': 'msat'},
                        {'name': 'their_reserve_msat',
                         'type': 'msat'},
                        {'name': 'our_reserve_msat',
                         'type': 'msat'},
                        {'name': 'spendable_msat',
                         'type': 'msat'},
                        {'name': 'receivable_msat',
                         'type': 'msat'},
                        {'name': 'minimum_htlc_in_msat',
                         'type': 'msat'},
                        {'name': 'minimum_htlc_out_msat',
                         'type': 'msat'},
                        {'name': 'maximum_htlc_out_msat',
                         'type': 'msat'},
                        {'name': 'their_to_self_delay',
                         'type': 'u32'},
                        {'name': 'our_to_self_delay',
                         'type': 'u32'},
                        {'name': 'max_accepted_htlcs',
                         'type': 'u32'},
                        {'name': 'alias_local',
                         'type': 'short_channel_id'},
                        {'name': 'alias_remote',
                         'type': 'short_channel_id'},
                        {'name': 'in_payments_offered',
                         'type': 'u64'},
                        {'name': 'in_offered_msat',
                         'type': 'msat'},
                        {'name': 'in_payments_fulfilled',
                         'type': 'u64'},
                        {'name': 'in_fulfilled_msat',
                         'type': 'msat'},
                        {'name': 'out_payments_offered',
                         'type': 'u64'},
                        {'name': 'out_offered_msat',
                         'type': 'msat'},
                        {'name': 'out_payments_fulfilled',
                         'type': 'u64'},
                        {'name': 'out_fulfilled_msat',
                         'type': 'msat'},
                        {'name': 'last_stable_connection',
                         'type': 'u64'},
                        {'name': 'close_to_addr',
                         'type': 'string'},
                        {'name': 'last_tx_fee_msat',
                         'type': 'msat'}]},
        'peerchannels_features': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'features',
                         'type': 'string'}]},
        'peerchannels_htlcs': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'direction',
                         'type': 'string'},
                        {'name': 'id',
                         'type': 'u64'},
                        {'name': 'amount_msat',
                         'type': 'msat'},
                        {'name': 'expiry',
                         'type': 'u32'},
                        {'name': 'payment_hash',
                         'type': 'hash'},
                        {'name': 'local_trimmed',
                         'type': 'boolean'},
                        {'name': 'status',
                         'type': 'string'},
                        {'name': 'state',
                         'type': 'string'}]},
        'peerchannels_inflight': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'funding_txid',
                         'type': 'txid'},
                        {'name': 'funding_outnum',
                         'type': 'u32'},
                        {'name': 'feerate',
                         'type': 'string'},
                        {'name': 'total_funding_msat',
                         'type': 'msat'},
                        {'name': 'splice_amount',
                         'type': 's64'},
                        {'name': 'our_funding_msat',
                         'type': 'msat'},
                        {'name': 'scratch_txid',
                         'type': 'txid'}]},
        'peerchannels_status': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'status',
                         'type': 'string'}]},
        'peerchannels_state_changes': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'timestamp',
                         'type': 'string'},
                        {'name': 'old_state',
                         'type': 'string'},
                        {'name': 'new_state',
                         'type': 'string'},
                        {'name': 'cause',
                         'type': 'string'},
                        {'name': 'message',
                         'type': 'string'}]},
        'peerchannels_channel_type_bits': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'bits',
                         'type': 'u64'}]},
        'peerchannels_channel_type_names': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'names',
                         'type': 'string'}]},
        'transactions': {
            'indices': [['hash']],
            'columns': [{'name': 'hash',
                         'type': 'txid'},
                        {'name': 'rawtx',
                         'type': 'hex'},
                        {'name': 'blockheight',
                         'type': 'u32'},
                        {'name': 'txindex',
                         'type': 'u32'},
                        {'name': 'locktime',
                         'type': 'u32'},
                        {'name': 'version',
                         'type': 'u32'}]},
        'transactions_inputs': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'txid',
                         'type': 'hex'},
                        {'name': 'idx',
                         'type': 'u32'},
                        {'name': 'sequence',
                         'type': 'u32'}]},
        'transactions_outputs': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'idx',
                         'type': 'u32'},
                        {'name': 'amount_msat',
                         'type': 'msat'},
                        {'name': 'scriptPubKey',
                         'type': 'hex'}]},
        'chainmoves': {
            'indices': [['account_id']],
            'columns': [{'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'account_id',
                         'type': 'string'},
                        {'name': 'credit_msat',
                         'type': 'msat'},
                        {'name': 'debit_msat',
                         'type': 'msat'},
                        {'name': 'timestamp',
                         'type': 'u64'},
                        {'name': 'primary_tag',
                         'type': 'string'},
                        {'name': 'peer_id',
                         'type': 'pubkey'},
                        {'name': 'originating_account',
                         'type': 'string'},
                        {'name': 'spending_txid',
                         'type': 'txid'},
                        {'name': 'utxo',
                         'type': 'outpoint'},
                        {'name': 'payment_hash',
                         'type': 'hash'},
                        {'name': 'output_msat',
                         'type': 'msat'},
                        {'name': 'output_count',
                         'type': 'u32'},
                        {'name': 'blockheight',
                         'type': 'u32'}]},
        'chainmoves_extra_tags': {
            'columns': [{'name': 'row',
                         'type': 'u64'},
                        {'name': 'arrindex',
                         'type': 'u64'},
                        {'name': 'extra_tags',
                         'type': 'string'}]},
        'channelmoves': {
            'indices': [['account_id'], ['payment_hash']],
            'columns': [{'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'account_id',
                         'type': 'string'},
                        {'name': 'credit_msat',
                         'type': 'msat'},
                        {'name': 'debit_msat',
                         'type': 'msat'},
                        {'name': 'timestamp',
                         'type': 'u64'},
                        {'name': 'primary_tag',
                         'type': 'string'},
                        {'name': 'payment_hash',
                         'type': 'hash'},
                        {'name': 'part_id',
                         'type': 'u64'},
                        {'name': 'group_id',
                         'type': 'u64'},
                        {'name': 'fees_msat',
                         'type': 'msat'}]},
        'bkpr_accountevents': {
            'columns': [{'name': 'account',
                         'type': 'string'},
                        {'name': 'type',
                         'type': 'string'},
                        {'name': 'tag',
                         'type': 'string'},
                        {'name': 'credit_msat',
                         'type': 'msat'},
                        {'name': 'debit_msat',
                         'type': 'msat'},
                        {'name': 'currency',
                         'type': 'string'},
                        {'name': 'timestamp',
                         'type': 'u32'},
                        {'name': 'currencyrate',
                         'type': 'number'},
                        {'name': 'description',
                         'type': 'string'},
                        {'name': 'outpoint',
                         'type': 'string'},
                        {'name': 'blockheight',
                         'type': 'u32'},
                        {'name': 'origin',
                         'type': 'string'},
                        {'name': 'payment_id',
                         'type': 'hex'},
                        {'name': 'txid',
                         'type': 'txid'},
                        {'name': 'fees_msat',
                         'type': 'msat'},
                        {'name': 'is_rebalance',
                         'type': 'boolean'},
                        {'name': 'part_id',
                         'type': 'u32'}]},
        'bkpr_income': {
            'columns': [{'name': 'account',
                         'type': 'string'},
                        {'name': 'tag',
                         'type': 'string'},
                        {'name': 'credit_msat',
                         'type': 'msat'},
                        {'name': 'debit_msat',
                         'type': 'msat'},
                        {'name': 'currency',
                         'type': 'string'},
                        {'name': 'timestamp',
                         'type': 'u32'},
                        {'name': 'description',
                         'type': 'string'},
                        {'name': 'outpoint',
                         'type': 'string'},
                        {'name': 'txid',
                         'type': 'txid'},
                        {'name': 'payment_id',
                         'type': 'hex'}]},
        'networkevents': {
            'columns': [{'name': 'created_index',
                         'type': 'u64'},
                        {'name': 'timestamp',
                         'type': 'u64'},
                        {'name': 'peer_id',
                         'type': 'pubkey'},
                        {'name': 'type',
                         'type': 'string'},
                        {'name': 'reason',
                         'type': 'string'},
                        {'name': 'duration_nsec',
                         'type': 'u64'},
                        {'name': 'connect_attempted',
                         'type': 'boolean'}]},
    }

    sqltypemap = {'string': 'TEXT',
                  'boolean': 'INTEGER',
                  'u8': 'INTEGER',
                  'u16': 'INTEGER',
                  'u32': 'INTEGER',
                  'u64': 'INTEGER',
                  's64': 'INTEGER',
                  'msat': 'INTEGER',
                  'hex': 'BLOB',
                  'hash': 'BLOB',
                  'txid': 'BLOB',
                  'outpoint': 'TEXT',
                  'pubkey': 'BLOB',
                  'secret': 'BLOB',
                  'number': 'REAL',
                  'short_channel_id': 'TEXT'}

    # Check schemas match
    for table, schema in expected_schemas.items():
        res = only_one(l2.rpc.listsqlschemas(table)['schemas'])
        assert res['tablename'] == table
        assert res.get('indices') == schema.get('indices')
        # Those without a created_index get an *explicit* rowid;
        if any([c['name'] == 'created_index' for c in schema['columns']]):
            prefix = []
        else:
            prefix = [{'name': 'rowid', 'type': 'u64'}]
        sqlcolumns = [{'name': c['name'], 'type': sqltypemap[c['type']]} for c in prefix + schema['columns']]
        assert res['columns'] == sqlcolumns

    # Make sure we didn't miss any
    assert (sorted([s['tablename'] for s in l1.rpc.listsqlschemas()['schemas']])
            == sorted(expected_schemas.keys()))
    assert len(l1.rpc.listsqlschemas()['schemas']) == len(expected_schemas)

    # We need one closed channel (but open a new one)
    l2.rpc.close(l1.info['id'])
    bitcoind.generate_block(1, wait_for_mempool=1)
    scid, _ = l1.fundchannel(l2)
    # Completely forget old channel
    bitcoind.generate_block(99)
    wait_for(lambda: len(l2.rpc.listpeerchannels()['channels']) == 2)

    # Make sure l3 sees new channel
    wait_for(lambda: len(l3.rpc.listchannels(scid)['channels']) == 2)

    # Make sure we have a node_announcement for l1
    wait_for(lambda: l2.rpc.listnodes(l1.info['id'])['nodes'] != [])

    # Under valgrind, the senders can still be digesting the blocks
    # above and pick a stale blockheight for the payments below, which
    # the caught-up peers reject as expiry_too_soon.
    sync_blockheight(bitcoind, [l1, l2, l3])

    # This should create a forward through l2
    l1.rpc.xpay(l3.rpc.invoice(amount_msat=12300, label='inv1', description='description')['bolt11'])

    # Very rough checks of other list commands (make sure l2 has one of each)
    l2.rpc.offer(1, 'desc')
    l2.rpc.invoice(1, 'label', 'desc')
    l2.rpc.xpay(l3.rpc.invoice(amount_msat=12300, label='inv2', description='description')['bolt11'])

    # And I need at least one HTLC in-flight so listpeers.channels.htlcs isn't empty:
    l3.rpc.plugin_start(os.path.join(os.getcwd(), 'tests/plugins/hold_invoice.py'))
    inv = l3.rpc.invoice(amount_msat=12300, label='inv3', description='description')
    route = l1.single_route(l3.info['id'], 12300)
    l1.rpc.sendpay(route, inv['payment_hash'], payment_secret=inv['payment_secret'])
    # And an in-flight channel open...
    l2.openchannel(l3, confirm=False, wait_for_announce=False)

    for table, schema in expected_schemas.items():
        ret = l2.rpc.sql("SELECT * FROM {};".format(table))
        # If you have created_index, we don't create an explicit rowid.
        has_rowid = not any([c['name'] == 'created_index' for c in schema['columns']])

        if has_rowid:
            assert len(ret['rows'][0]) == 1 + len(schema['columns'])

            # First column is always rowid!
            for row in ret['rows']:
                assert row[0] > 0
        else:
            assert len(ret['rows'][0]) == len(schema['columns'])

        for col in schema['columns']:
            # We will get a complaint for trying to access deprecated cols by name:
            if 'deprecated' in col:
                name = f'{table}.{col["name"]}'
                with pytest.raises(RpcError, match=fr'query failed with access to {name} is prohibited \(Deprecated column table {name}\)'):
                    l2.rpc.sql("SELECT {} FROM {};".format(col['name'], table))
                continue
            val = only_one(l2.rpc.sql("SELECT {} FROM {};".format(col['name'], table))['rows'][0])
            # Could be null
            if val is None:
                continue
            if col['type'] == "hex":
                bytes.fromhex(val)
            elif col['type'] in ("hash", "secret", "txid"):
                assert len(bytes.fromhex(val)) == 32
            elif col['type'] == "pubkey":
                assert len(bytes.fromhex(val)) == 33
            elif col['type'] in ("msat", "integer", "s64", "u64", "u32", "u16", "u8", "boolean"):
                int(val)
            elif col['type'] == "number":
                float(val)
            elif col['type'] == "string":
                val += ""
            elif col['type'] == "short_channel_id":
                assert len(val.split('x')) == 3
            elif col['type'] == "outpoint":
                txid, vout = val.split(':')
                assert len(bytes.fromhex(txid)) == 32
                int(vout)
            else:
                assert False

    ret = l2.rpc.sql("SELECT in_htlc_id,out_msat,status,out_htlc_id FROM forwards WHERE in_htlc_id = 0;")
    assert only_one(ret['rows']) == [0, 12300, 'settled', 0]

    with pytest.raises(RpcError, match='Unauthorized'):
        l2.rpc.sql("DELETE FROM forwards;")

    assert len(l3.rpc.sql("SELECT * FROM channels;")['rows']) == 4
    # Check that channels gets refreshed!
    scid = l1.get_channel_scid(l2)
    l1.rpc.setchannel(scid, feebase=123)
    wait_for(lambda: l3.rpc.sql("SELECT short_channel_id FROM channels WHERE base_fee_millisatoshi = 123;")['rows'] == [[scid]])
    l3.daemon.wait_for_log("Refreshing channels...")
    l3.daemon.wait_for_log("Refreshing channel: {}".format(scid))

    # This has to wait for the hold_invoice plugin to let go!
    open(os.path.join(l3.daemon.lightning_dir, TEST_NETWORK, "unhold"), "w").close()
    txid = only_one(l1.rpc.close(l2.info['id'])['txids'])
    bitcoind.generate_block(73, wait_for_mempool=txid)
    wait_for(lambda: len(l3.rpc.listchannels(source=l1.info['id'])['channels']) == 0)
    assert len(l3.rpc.sql("SELECT * FROM channels WHERE source = X'{}';".format(l1.info['id']))['rows']) == 0
    l3.daemon.wait_for_log("Deleting channel: {}".format(scid))

    # No deprecated fields!
    with pytest.raises(RpcError, match='query failed with no such column: funding_local_msat'):
        l2.rpc.sql("SELECT funding_local_msat FROM peerchannels;")

    with pytest.raises(RpcError, match='query failed with no such column: funding_remote_msat'):
        l2.rpc.sql("SELECT funding_remote_msat FROM peerchannels;")

    with pytest.raises(RpcError, match='query failed with no such table: peers_channels'):
        l2.rpc.sql("SELECT * FROM peers_channels;")

    # Test subobject case (option_will_fund)
    ret = l2.rpc.sql("SELECT option_will_fund_lease_fee_base_msat,"
                     " option_will_fund_lease_fee_basis,"
                     " option_will_fund_funding_weight,"
                     " option_will_fund_channel_fee_max_base_msat,"
                     " option_will_fund_channel_fee_max_proportional_thousandths,"
                     " option_will_fund_compact_lease"
                     " FROM nodes WHERE HEX(nodeid) = '{}';".format(l2.info['id'].upper()))
    optret = only_one(l2.rpc.listnodes(l2.info['id'])['nodes'])['option_will_fund']
    row = only_one(ret['rows'])
    assert row == [v for v in optret.values()]

    # Correctly handles missing object.
    assert l2.rpc.sql("SELECT option_will_fund_lease_fee_base_msat,"
                      " option_will_fund_lease_fee_basis,"
                      " option_will_fund_funding_weight,"
                      " option_will_fund_channel_fee_max_base_msat,"
                      " option_will_fund_channel_fee_max_proportional_thousandths,"
                      " option_will_fund_compact_lease"
                      " FROM nodes WHERE HEX(nodeid) = '{}';".format(l1.info['id'].upper())) == {'rows': [[None] * 6]}

    # Test that nodes get updated.
    l2.stop()
    l2.daemon.opts["alias"] = "TESTALIAS"
    # Don't try to reuse the same db file!
    del l2.daemon.opts["dev-sqlfilename"]
    l2.start()
    # DEV appends stuff to alias!
    alias = l2.rpc.getinfo()['alias']
    assert alias == "TESTALIAS"
    l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
    wait_for(lambda: l3.rpc.sql("SELECT * FROM nodes WHERE alias = '{}'".format(alias))['rows'] != [])

    # Test json functions
    scidl1l3, _ = l1.fundchannel(l3)
    l1.rpc.xpay(l3.rpc.invoice(amount_msat=1000000, label='inv1000', description='description 1000 msat')['bolt11'])

    # Two channels, l1->l3 *may* have an HTLC in flight.
    ret = l1.rpc.sql("SELECT json_object('peer_id', hex(pc.peer_id), 'alias', alias, 'scid', short_channel_id, 'htlcs',"
                     " (SELECT json_group_array(json_object('id', hex(id), 'amount_msat', amount_msat))"
                     " FROM peerchannels_htlcs ph WHERE ph.row = pc.rowid)) FROM peerchannels pc JOIN nodes n"
                     " ON pc.peer_id = n.nodeid ORDER BY n.alias, pc.peer_id;")
    assert len(ret['rows']) == 2
    row1 = json.loads(only_one(ret['rows'][0]))
    row2 = json.loads(only_one(ret['rows'][1]))
    assert row1 in ({"peer_id": format(l3.info['id'].upper()),
                     "alias": l3.rpc.getinfo()['alias'],
                     "scid": scidl1l3,
                     "htlcs": []},
                    {"peer_id": format(l3.info['id'].upper()),
                     "alias": l3.rpc.getinfo()['alias'],
                     "scid": scidl1l3,
                     "htlcs": [{"id": "30", "amount_msat": 1000000}]})
    assert row2 == {"peer_id": format(l2.info['id'].upper()),
                    "alias": l2.rpc.getinfo()['alias'],
                    "scid": scid,
                    "htlcs": []}


def test_sql_deprecated(node_factory, bitcoind):
    l1, l2 = node_factory.line_graph(2, opts=[{'allow-deprecated-apis': True}, {}])

    # Even with deprecated APIs, this isn't there.
    with pytest.raises(RpcError, match="query failed with no such column: max_total_htlc_in_msat"):
        l1.rpc.sql("SELECT max_total_htlc_in_msat FROM peerchannels;")

    # But we can use a wildcard fine.
    ret = l2.rpc.sql("SELECT COUNT(*) FROM peerchannels;")
    assert ret == {'rows': [[1]]}


def test_sql_limit_per_list(node_factory):
    l1, l2, l3 = node_factory.line_graph(
        3, wait_for_announce=True, opts=[{}, {"dev-sqllistlimit": 10}, {}]
    )
    for i in range(20):
        inv = l3.rpc.invoice(1000, f"inv-{i}", f"inv-{i}")["bolt11"]
        l1.rpc.xpay(inv)
    l2.rpc.sql("SELECT created_index, payment_hash FROM channelmoves")


def test_plugin_persist_option(node_factory):
    """test that options from config file get remembered across plugin stop/start"""
    plugin_path = os.path.join(os.getcwd(), 'contrib/plugins/helloworld.py')

    l1 = node_factory.get_node(options={"plugin": plugin_path,
                                        "greeting": "Static option"})
    assert l1.rpc.call("hello") == "Static option world"
    c = l1.rpc.listconfigs('greeting')['configs']['greeting']
    assert c['source'] == "cmdline"
    assert c['value_str'] == "Static option"
    assert c['plugin'] == plugin_path
    l1.rpc.plugin_stop(plugin_path)
    assert 'greeting' not in l1.rpc.listconfigs()['configs']

    # Restart works
    l1.rpc.plugin_start(plugin_path)
    c = l1.rpc.listconfigs('greeting')['configs']['greeting']
    assert c['source'] == "cmdline"
    assert c['value_str'] == "Static option"
    assert c['plugin'] == plugin_path
    assert l1.rpc.call("hello") == "Static option world"
    l1.rpc.plugin_stop(plugin_path)
    assert 'greeting' not in l1.rpc.listconfigs()['configs']

    # This overrides!
    l1.rpc.plugin_start(plugin_path, greeting="Dynamic option")
    c = l1.rpc.listconfigs('greeting')['configs']['greeting']
    assert c['source'] == "pluginstart"
    assert c['value_str'] == "Dynamic option"
    assert c['plugin'] == plugin_path
    assert l1.rpc.call("hello") == "Dynamic option world"
    l1.rpc.plugin_stop(plugin_path)
    assert 'greeting' not in l1.rpc.listconfigs()['configs']

    # Now restored!
    l1.rpc.plugin_start(plugin_path)
    c = l1.rpc.listconfigs('greeting')['configs']['greeting']
    assert c['source'] == "cmdline"
    assert c['value_str'] == "Static option"
    assert c['plugin'] == plugin_path
    assert l1.rpc.call("hello") == "Static option world"


def test_all_subscription(node_factory, directory):
    """Ensure that registering for all notifications works."""
    plugin1 = os.path.join(os.getcwd(), 'tests/plugins/all_notifications.py')
    plugin2 = os.path.join(os.getcwd(), "tests/plugins/test_libplugin")

    l1, l2 = node_factory.line_graph(2, opts=[{"plugin": plugin1},
                                              {"plugin": plugin2}])

    l1.stop()
    l2.stop()

    # There will be a lot of these!
    for notstr in ("block_added: {'block_added': {'hash': ",
                   "balance_snapshot: {'balance_snapshot': {'node_id': ",
                   "connect: {'connect': {'id': ",
                   "channel_state_changed: {'channel_state_changed': {'peer_id': ",
                   "shutdown: {'shutdown': {}"):
        assert l1.daemon.is_in_log(f".*plugin-all_notifications.py: notification {notstr}.*")

    for notstr in ('block_added: ',
                   'balance_snapshot: ',
                   'channel_state_changed: {'):
        assert l2.daemon.is_in_log(f'.*test_libplugin: all: {notstr}.*')

    # shutdown and connect are subscribed before the wildcard, so is handled by that handler
    assert not l2.daemon.is_in_log(f'.*test_libplugin: all: shutdown.*')
    assert not l2.daemon.is_in_log(f'.*test_libplugin: all: connect.*')


def test_dynamic_option_python_plugin(node_factory):
    plugin = os.path.join(os.getcwd(), "tests/plugins/dynamic_option.py")
    l1 = node_factory.get_node(options={"plugin": plugin})
    result = l1.rpc.listconfigs("test-dynamic-config")

    assert result["configs"]["test-dynamic-config"]["value_str"] == "initial"

    assert l1.rpc.dynamic_option_report()['test-dynamic-config'] == 'initial'
    result = l1.rpc.setconfig("test-dynamic-config", "changed")
    assert result["config"]["value_str"] == "changed"
    assert l1.rpc.dynamic_option_report()['test-dynamic-config'] == 'changed'

    l1.daemon.wait_for_log(
        'dynamic_option.py:.*Setting config test-dynamic-config to changed'
    )

    with pytest.raises(RpcError, match="I don't like bad values!"):
        l1.rpc.setconfig("test-dynamic-config", "bad value")

    # Does not alter value!
    assert l1.rpc.dynamic_option_report()['test-dynamic-config'] == 'changed'


def test_renepay_not_important(node_factory):
    # I mean, it's *important*, it's just not "mission-critical" just yet!
    l1 = node_factory.get_node()

    assert 'cln-renepay' not in l1.rpc.listconfigs()['configs']['important-plugin']['values_str']
    assert [p['active'] for p in l1.rpc.plugin_list()['plugins'] if p['name'].endswith('cln-renepay')] == [True]

    # We can kill it without cln dying.
    line = l1.daemon.is_in_log(r'.*started\([0-9]*\).*plugins/cln-renepay')
    pidstr = re.search(r'.*started\(([0-9]*)\).*plugins/cln-renepay', line).group(1)
    os.kill(int(pidstr), signal.SIGKILL)
    l1.daemon.wait_for_log('plugin-cln-renepay: Killing plugin: exited during normal operation')

    # But we don't shut down, and we can restrart.
    assert [p for p in l1.rpc.plugin_list()['plugins'] if p['name'].endswith('cln-renepay')] == []
    l1.rpc.plugin_start(os.path.join(os.getcwd(), 'plugins/cln-renepay'))


@unittest.skipIf(VALGRIND, "Valgrind doesn't handle bad #! lines the same")
def test_plugin_nostart(node_factory):
    "Should not appear in list if it didn't even start"

    l1 = node_factory.get_node()
    with pytest.raises(RpcError, match="badinterp.py: opening pipe: No such file or directory"):
        l1.rpc.plugin_start(os.path.join(os.getcwd(), 'tests/plugins/badinterp.py'))

    assert [p['name'] for p in l1.rpc.plugin_list()['plugins'] if 'badinterp' in p['name']] == []


def test_plugin_startdir_lol(node_factory):
    """Though we fail to start many of them, we don't crash!"""
    l1 = node_factory.get_node(
        broken_log='.*',
        options={'dev-plugin-startup-timeout-secs': 30 if VALGRIND else 10},
    )
    l1.rpc.plugin_startdir(os.path.join(os.getcwd(), 'tests/plugins'))


def test_autoclean_batch(node_factory):
    l1 = node_factory.get_node()

    # Many expired invoices
    for i in range(100):
        l1.rpc.invoice(amount_msat=12300, label=f'inv1{i}', description='description', expiry=1)

    time.sleep(3)
    l1.rpc.setconfig('dev-autoclean-max-batch', 2)

    # Test manual clean
    ret = l1.rpc.autoclean_once('expiredinvoices', 1)
    assert ret == {'autoclean': {'expiredinvoices': {'cleaned': 100, 'uncleaned': 0}}}

    for i in range(100):
        l1.rpc.invoice(amount_msat=12300, label=f'inv2{i}', description='description', expiry=1)

    time.sleep(3)

    # Test cycle clean
    assert (l1.rpc.autoclean_status('expiredinvoices')
            == {'autoclean': {'expiredinvoices': {'enabled': False, 'cleaned': 100}}})

    l1.rpc.setconfig('autoclean-expiredinvoices-age', 2)
    assert (l1.rpc.autoclean_status('expiredinvoices')
            == {'autoclean': {'expiredinvoices': {'enabled': True, 'cleaned': 100, 'age': 2}}})

    l1.rpc.setconfig('autoclean-cycle', 1)
    wait_for(lambda: l1.rpc.autoclean_status('expiredinvoices')
             == {'autoclean': {'expiredinvoices': {'enabled': True, 'cleaned': 200, 'age': 2}}})


def test_sql_crash(node_factory, bitcoind):
    """sub-object with inner-sub-object is missing -> Crash.  This only
    happens for local and remote inside listpeerchannels.update (for
    now).

    """
    l1, l2 = node_factory.line_graph(2, fundchannel=False)

    addr = l1.rpc.newaddr('bech32')['bech32']
    bitcoind.rpc.sendtoaddress(addr, 1)
    bitcoind.generate_block(1)

    wait_for(lambda: l1.rpc.listfunds()['outputs'] != [])

    l1.rpc.fundchannel_start(l2.info['id'], '10000000sat')

    assert 'updates' not in only_one(l1.rpc.listpeerchannels()['channels'])
    l1.rpc.sql(f"SELECT * FROM peerchannels;")


def test_sql_parallel(node_factory, executor):
    """Parallel refreshes of tables causes SQL errors:
    Error executing INSERT INTO chainmoves VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?); on row 0: UNIQUE constraint failed: chainmoves.created_index
    """
    l1, l2 = node_factory.line_graph(2)

    futs = []
    for _ in range(5):
        futs.append(executor.submit(l1.rpc.sql, "SELECT * FROM chainmoves"))
    for f in futs:
        f.result(TIMEOUT)


def test_sql_during_change(node_factory):
    l1 = node_factory.get_node()

    labels = [f"test_sql_during_delete{i:02}" for i in range(10)]
    for l in labels:
        l1.rpc.invoice(100, l, l)
    assert l1.rpc.sql("SELECT amount_msat, description, status FROM invoices ORDER BY description") == {'rows': [[100, l, 'unpaid'] for l in labels]}

    # It should wait on correct values
    l1.daemon.wait_for_logs(['lightningd: waiting on invoices created 11$',
                             'lightningd: waiting on invoices updated 1$',
                             'lightningd: waiting on invoices deleted 1$'])

    # Should notice extra one (note shorter expiry)
    l = f"test_sql_during_delete{11}"
    l1.rpc.invoice(100, l, l, expiry=10)
    labels.append(l)
    assert l1.rpc.sql("SELECT amount_msat, description, status FROM invoices ORDER BY description") == {'rows': [[100, l, 'unpaid'] for l in labels]}

    l1.daemon.wait_for_log('invoices: records created, inserting from 11')
    assert not l1.daemon.is_in_log('invoices: records updated')
    assert not l1.daemon.is_in_log('invoices: total reload due to delete')

    # Should notice delete.
    l1.rpc.delinvoice(labels[0], 'unpaid')
    del labels[0]
    assert l1.rpc.sql("SELECT amount_msat, description, status FROM invoices ORDER BY description") == {'rows': [[100, l, 'unpaid'] for l in labels]}

    l1.daemon.wait_for_log('invoices: total reload due to delete')

    # Should notice change once invoice has expired.
    wait_for(lambda: only_one(l1.rpc.listinvoices(label=labels[-1])['invoices'])['status'] != 'unpaid', timeout=10 + TIMEOUT)
    assert l1.rpc.sql("SELECT amount_msat, description, status FROM invoices ORDER BY description") == {'rows': [[100, l, 'unpaid'] for l in labels[:-1]] + [[100, labels[-1], 'expired']]}
    l1.daemon.wait_for_log('invoices: records updated, updating from 1')


def test_listchannels_broken_message(node_factory):
    """This gave a bogus BROKEN message with deprecated-apis enabled"""
    l1 = node_factory.get_node(options={'allow-deprecated-apis': True})

    l1.rpc.listchannels()


def test_important_plugin_shutdown(node_factory):
    """We can shutdown an important plugin (as long as it's dynamic) without dying"""

    l1 = node_factory.get_node()

    l1.rpc.plugin_stop("pay")
    l1.rpc.plugin_start(os.path.join(os.getcwd(), 'plugins/pay'))


@unittest.skipIf(VALGRIND, "It does not play well with prompt and key derivation.")
@pytest.mark.parametrize("old_hsmsecret", [True, False])
def test_exposesecret(node_factory, old_hsmsecret):
    l1, l2 = node_factory.get_nodes(2, opts=[{'exposesecret-passphrase': "test_exposesecret", 'old_hsmsecret': old_hsmsecret}, {}])

    # listconfigs will conceal the value for us, even if we ask directly.
    l1.rpc.listconfigs()['configs']['exposesecret-passphrase']['value_str'] == '...'
    l1.rpc.listconfigs('exposesecret-passphrase')['configs']['exposesecret-passphrase']['value_str'] == '...'

    # l2 won't expose the secret!
    with pytest.raises(RpcError, match="exposesecrets-passphrase is not set"):
        l2.rpc.exposesecret(passphrase='test_exposesecret')

    # check command does the same.
    with pytest.raises(RpcError, match="exposesecrets-passphrase is not set"):
        l2.rpc.check('exposesecret', passphrase='test_exposesecret')

    # l1, bad pass phrase
    with pytest.raises(RpcError, match="passphrase does not match exposesecrets-passphrase"):
        l1.rpc.exposesecret(passphrase='test_exposesecret2')

    # Bad identifier length
    for invalid in ('', 'x', 'xxxxx'):
        with pytest.raises(RpcError, match="must be 4 characters"):
            l1.rpc.exposesecret(passphrase='test_exposesecret', identifier=invalid)

    # Bad case
    for invalid in ('CLNX', 'Clnx', 'clnX'):
        with pytest.raises(RpcError, match="must be lower-case"):
            l1.rpc.exposesecret(passphrase='test_exposesecret', identifier=invalid)

    # Bad identifier chars
    for invalid in ('cln1', 'clno', 'clnb', 'clni'):
        with pytest.raises(RpcError, match="must be valid bech32 string"):
            l1.rpc.exposesecret(passphrase='test_exposesecret', identifier=invalid)

    if old_hsmsecret:
        # As given by lightning-hsmtool:
        # $ ./tools/lightning-hsmtool getcodexsecret /tmp/ltests-10uyxcnw/test_exposesecret_1/lightning-1/regtest/hsm_secret junr
        # cl10junrsd35kw6r5de5kueedxyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqj00m675kxffh
        # $ ./tools/lightning-hsmtool getcodexsecret /tmp/ltests-10uyxcnw/test_exposesecret_1/lightning-1/regtest/hsm_secret junx
        # cl10junxsd35kw6r5de5kueedxyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mdtn5lql6p8m
        # $ ./tools/lightning-hsmtool getcodexsecret /tmp/ltests-10uyxcnw/test_exposesecret_1/lightning-1/regtest/hsm_secret cln2
        # cl10cln2sd35kw6r5de5kueedxyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2v3y60yxxn4mq
        assert l1.rpc.exposesecret(passphrase='test_exposesecret') == {'codex32': 'cl10junrsd35kw6r5de5kueedxyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqj00m675kxffh',
                                                                       'identifier': 'junr'}

        assert l1.rpc.exposesecret(passphrase='test_exposesecret', identifier='cln2') == {'codex32': 'cl10cln2sd35kw6r5de5kueedxyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2v3y60yxxn4mq',
                                                                                          'identifier': 'cln2'}
    else:
        # As given by lightning-hsmtool:
        # $ ./tools/lightning-hsmtool getcodexsecret /tmp/ltests-2xbjux9b/test_exposesecret_1/lightning-1/regtest/hsm_secret stra
        # cl10strasmms5axpgnml3svm0urkrvv2cuvxmz0xyd3dlfhaljvcy5wuu2gts07pad39rz85w6
        # $ ./tools/lightning-hsmtool getcodexsecret /tmp/ltests-2xbjux9b/test_exposesecret_1/lightning-1/regtest/hsm_secret junx
        # cl10junxsmms5axpgnml3svm0urkrvv2cuvxmz0xyd3dlfhaljvcy5wuu2gtsfcrlankxlxmaa
        # $ ./tools/lightning-hsmtool getcodexsecret /tmp/ltests-2xbjux9b/test_exposesecret_1/lightning-1/regtest/hsm_secret cln2
        # cl10cln2smms5axpgnml3svm0urkrvv2cuvxmz0xyd3dlfhaljvcy5wuu2gtse0ls5gdqx00px
        assert l1.rpc.exposesecret(passphrase='test_exposesecret') == {'codex32': 'cl10strasmms5axpgnml3svm0urkrvv2cuvxmz0xyd3dlfhaljvcy5wuu2gts07pad39rz85w6',
                                                                       'identifier': 'stra',
                                                                       'mnemonic': 'hockey enroll sure trip track rescue original plate abandon abandon abandon account'}
        assert l1.rpc.exposesecret(passphrase='test_exposesecret', identifier='cln2') == {'codex32': 'cl10cln2smms5axpgnml3svm0urkrvv2cuvxmz0xyd3dlfhaljvcy5wuu2gtse0ls5gdqx00px',
                                                                                          'identifier': 'cln2',
                                                                                          'mnemonic': 'hockey enroll sure trip track rescue original plate abandon abandon abandon account'}

    # FIXME: runtime config for alias!!
    l1.stop()
    l1.daemon.opts["alias"] = 'J1U1IOBiobN'
    l1.start()

    if old_hsmsecret:
        assert l1.rpc.exposesecret(passphrase='test_exposesecret') == {'codex32': 'cl10junxsd35kw6r5de5kueedxyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mdtn5lql6p8m',
                                                                       'identifier': 'junx'}
    else:
        assert l1.rpc.exposesecret(passphrase='test_exposesecret') == {'codex32': 'cl10junxsmms5axpgnml3svm0urkrvv2cuvxmz0xyd3dlfhaljvcy5wuu2gtsfcrlankxlxmaa',
                                                                       'identifier': 'junx',
                                                                       'mnemonic': 'hockey enroll sure trip track rescue original plate abandon abandon abandon account'}


@unittest.skipIf(VALGRIND, "It does not play well with prompt and key derivation.")
def test_exposesecret_with_hsm_passphrase(node_factory):
    """Test that exposesecret plugin correctly handles hsm-passphrase option"""
    # Create a node with exposesecret-passphrase option
    l1 = node_factory.get_node(options={
        'exposesecret-passphrase': "test_exposesecret",
    }, start=False)

    hsm_path = os.path.join(l1.daemon.lightning_dir, TEST_NETWORK, "hsm_secret")
    if os.path.exists(hsm_path):
        os.remove(hsm_path)

    # Generate hsm_secret with mnemonic and passphrase using hsmtool
    mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    hsm_passphrase = "test_hsm_passphrase"  # Any passphrase, since we expect exposesecret to fail
    expected_format = "mnemonic with passphrase"

    hsmtool = HsmTool(node_factory.directory, "generatehsm", hsm_path)
    master_fd, slave_fd = os.openpty()
    hsmtool.start(stdin=slave_fd)
    hsmtool.wait_for_log(r"Introduce your BIP39 word list")
    write_all(master_fd, f"{mnemonic}\n".encode("utf-8"))
    hsmtool.wait_for_log(r"Enter your passphrase:")
    write_all(master_fd, f"{hsm_passphrase}\n".encode("utf-8"))
    assert hsmtool.proc.wait(WAIT_TIMEOUT) == 0
    hsmtool.is_in_log(r"New hsm_secret file created")
    hsmtool.is_in_log(f"Format: {expected_format}")
    os.close(master_fd)
    os.close(slave_fd)

    # Add --hsm-passphrase option to trigger interactive prompting
    l1.daemon.opts["hsm-passphrase"] = None

    # Create a pty to handle the interactive passphrase prompt
    master_fd2, slave_fd2 = os.openpty()
    l1.daemon.start(stdin=slave_fd2, wait_for_initialized=False)

    # Wait for the passphrase prompt and provide it
    l1.daemon.wait_for_log("Enter hsm_secret passphrase:")
    print(f"DEBUG: About to send passphrase: '{hsm_passphrase}'")
    passphrase_bytes = f"{hsm_passphrase}\n".encode("utf-8")
    print(f"DEBUG: Passphrase bytes: {passphrase_bytes}")
    write_all(master_fd2, passphrase_bytes)
    print("DEBUG: Passphrase sent!")

    # Wait for the node to be ready
    l1.daemon.wait_for_log("Server started with public key")

    os.close(master_fd2)
    os.close(slave_fd2)

    # Test that exposesecret fails with mnemonic+passphrase format since it needs a passphrase
    with pytest.raises(RpcError, match="Secret with passphrase is not supported"):
        l1.rpc.exposesecret(passphrase="test_exposesecret")


@unittest.skipIf(VALGRIND, "It does not play well with prompt and key derivation.")
def test_exposesecret_with_mnemonic_no_passphrase(node_factory):
    """Test that exposesecret plugin works correctly with mnemonic-based hsm_secret without passphrase"""
    # Create a node with exposesecret-passphrase option
    l1 = node_factory.get_node(options={
        'exposesecret-passphrase': "test_exposesecret",
    }, start=False)
    hsm_path = os.path.join(l1.daemon.lightning_dir, TEST_NETWORK, "hsm_secret")
    if os.path.exists(hsm_path):
        os.remove(hsm_path)

    # Generate hsm_secret with mnemonic and no passphrase using hsmtool
    mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    hsmtool = HsmTool(node_factory.directory, "generatehsm", hsm_path)
    master_fd, slave_fd = os.openpty()
    hsmtool.start(stdin=slave_fd)
    hsmtool.wait_for_log(r"Introduce your BIP39 word list")
    write_all(master_fd, f"{mnemonic}\n".encode("utf-8"))
    hsmtool.wait_for_log(r"Enter your passphrase:")
    write_all(master_fd, "\n".encode("utf-8"))
    assert hsmtool.proc.wait(WAIT_TIMEOUT) == 0

    # Start the daemon normally (no hsm-passphrase option needed for mnemonic without passphrase)
    l1.start()

    # Test that exposesecret works correctly with mnemonic-based hsm_secret without passphrase
    result = l1.rpc.exposesecret(passphrase="test_exposesecret")
    assert result == {
        'codex32': 'cl10peevst6cqh0wu7p5ssjyf4z4ez42ks9jlt3zneju9uuypr2hddak6tlqsjhsks4laxts8q',
        'identifier': 'peev',
        'mnemonic': 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
    }


def test_peer_storage(node_factory, bitcoind):
    """Test that we offer and re-xmit peer storage for our peers if they have a channel or are explicitly enabled"""
    l1, l2, l3 = node_factory.get_nodes(3,
                                        opts={'may_reconnect': True,
                                              'dev-no-reconnect': None})

    # Connect them, no peer storage yet anyway.
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    assert not l1.daemon.is_in_log(r'WIRE_PEER_STORAGE_RETRIEVAL')
    assert not l2.daemon.is_in_log(r'WIRE_PEER_STORAGE_RETRIEVAL')

    # And they won't store.
    assert l1.rpc.listdatastore(['chanbackup', 'peers', l2.info['id']]) == {'datastore': []}
    assert l2.rpc.listdatastore(['chanbackup', 'peers', l1.info['id']]) == {'datastore': []}

    # Reconnect, still no xmit.
    l1.rpc.disconnect(l2.info['id'])
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # Give it time to make sure we *would* catch it if it happened.
    time.sleep(10)
    assert not l1.daemon.is_in_log(r'WIRE_PEER_STORAGE_RETRIEVAL')
    assert not l2.daemon.is_in_log(r'WIRE_PEER_STORAGE_RETRIEVAL')

    # But we can force it manually by creating an empty one.
    l1.rpc.datastore(['chanbackup', 'peers', l2.info['id']], hex='')
    assert l1.rpc.listdatastore(['chanbackup', 'peers', l2.info['id']])['datastore'][0]['hex'] == ''
    l1.restart()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    # Note: l1 may or may not send peer_storage_retrieval: if it
    # receives storage fast enough, it will, otherwise not.
    wait_for(lambda: l1.rpc.listdatastore(['chanbackup', 'peers', l2.info['id']])['datastore'][0]['hex'] != '')

    # Next reconnect, l1 will send it back.
    l1.rpc.disconnect(l2.info['id'])
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    l1.daemon.wait_for_log(r'peer_out WIRE_PEER_STORAGE_RETRIEVAL')
    l2.daemon.wait_for_log(r'peer_in WIRE_PEER_STORAGE_RETRIEVAL')
    assert not l1.daemon.is_in_log(r'peer_in WIRE_PEER_STORAGE_RETRIEVAL')
    assert not l2.daemon.is_in_log(r'peer_out WIRE_PEER_STORAGE_RETRIEVAL')

    # It must be valid.
    l2.daemon.wait_for_log(r'Received peer_storage from peer')
    assert not l2.daemon.is_in_log(r'PeerStorageFailed')

    # l2 will only store if we have an ESTABLISHED channel.
    l1.openchannel(l2, confirm=False, wait_for_announce=False)
    assert l2.rpc.listdatastore(['chanbackup', 'peers', l1.info['id']]) == {'datastore': []}

    # But it will create an entry once it hits CHANNELD_NORMAL.
    bitcoind.generate_block(1, wait_for_mempool=1)
    wait_for(lambda: l2.rpc.listdatastore(['chanbackup', 'peers', l1.info['id']]) != {'datastore': []})

    # Now it will store l1's backup when channels change.
    l1.openchannel(l3, wait_for_announce=False)
    wait_for(lambda: l2.rpc.listdatastore(['chanbackup', 'peers', l1.info['id']])['datastore'][0]['hex'] != '')

    # Now every time we reconnect, both sides restore.
    l1.restart()
    l1.rpc.connect(l2.info['id'], 'localhost', l2.port)

    l1.daemon.wait_for_logs([r'peer_out WIRE_PEER_STORAGE_RETRIEVAL',
                             r'peer_in WIRE_PEER_STORAGE_RETRIEVAL'])
    l2.daemon.wait_for_logs([r'peer_out WIRE_PEER_STORAGE_RETRIEVAL',
                             r'peer_in WIRE_PEER_STORAGE_RETRIEVAL'])

    # Even if we close channel, and it's long forgotten, we will store for
    # them as a courtesy.
    l1.rpc.close(l2.info['id'])
    assert len(l1.rpc.listpeerchannels()['channels']) == 2
    bitcoind.generate_block(100, wait_for_mempool=1)
    wait_for(lambda: len(l1.rpc.listpeerchannels()['channels']) == 1)

    # Now try restarting l2 and connecting that way instead.
    l2.restart()
    # Could happen before or after Started message.
    l2.daemon.logsearch_start = 0
    l2.daemon.wait_for_log("INFO.*chanbackup: Loaded 1 stored backups for peers")

    l2.rpc.connect(l1.info['id'], 'localhost', l1.port)

    l1.daemon.wait_for_logs([r'peer_out WIRE_PEER_STORAGE_RETRIEVAL',
                             r'peer_in WIRE_PEER_STORAGE_RETRIEVAL'])
    l2.daemon.wait_for_logs([r'peer_out WIRE_PEER_STORAGE_RETRIEVAL',
                             r'peer_in WIRE_PEER_STORAGE_RETRIEVAL'])

    # This should never happen
    assert not l1.daemon.is_in_log(r'PeerStorageFailed')
    assert not l2.daemon.is_in_log(r'PeerStorageFailed')


def test_pay_plugin_notifications(node_factory, bitcoind, chainparams):
    plugin = os.path.join(os.getcwd(), 'tests/plugins/all_notifications.py')
    opts = {"plugin": plugin,
            "xpay-handle-pay": False,
            "allow-deprecated-apis": True}

    l1, l2, l3 = node_factory.line_graph(3, opts=[opts, {}, {}],
                                         wait_for_announce=True)

    def zero_timestamps(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "timestamp":
                    obj[k] = 0
                else:
                    zero_timestamps(v)
        elif isinstance(obj, list):
            for item in obj:
                zero_timestamps(item)
        # other types are ignored
        return obj

    inv1 = l3.rpc.invoice(20000, "first", "desc")
    l1.rpc.pay(inv1['bolt11'])

    # It gets a channel hint update notification
    line = l1.daemon.wait_for_log(f"plugin-all_notifications.py: notification channel_hint_update: ")
    dict_str = line.split("notification channel_hint_update: ", 1)[1]
    data = zero_timestamps(ast.literal_eval(dict_str))

    channel_hint_update_core = {'scid': first_scid(l1, l2) + '/1',
                                'estimated_capacity_msat': 964719000 if chainparams['elements'] else 978718000,
                                'total_capacity_msat': 1000000000,
                                'timestamp': 0,
                                'enabled': True}
    channel_hint_update = {'origin': 'pay',
                           'channel_hint_update': channel_hint_update_core}

    assert data == channel_hint_update

    # It gets a success notification
    line = l1.daemon.wait_for_log(f"plugin-all_notifications.py: notification pay_success: ")
    dict_str = line.split("notification pay_success: ", 1)[1]
    data = ast.literal_eval(dict_str)
    success_core = {'payment_hash': inv1['payment_hash'],
                    'bolt11': inv1['bolt11']}
    success = {'origin': 'pay',
               'pay_success': success_core}
    assert data == success

    inv2 = l3.rpc.invoice(10000, "second", "desc")
    l3.rpc.delinvoice('second', 'unpaid')
    with pytest.raises(RpcError, match="WIRE_INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS"):
        l1.rpc.pay(inv2['bolt11'])

    line = l1.daemon.wait_for_log(f"plugin-all_notifications.py: notification pay_failure: ")
    dict_str = line.split("notification pay_failure: ", 1)[1]
    data = ast.literal_eval(dict_str)
    failure_core = {'payment_hash': inv2['payment_hash'], 'bolt11': inv2['bolt11'], 'error': {'message': 'failed: WIRE_INCORRECT_OR_UNKNOWN_PAYMENT_DETAILS (reply from remote)'}}
    failure = {'origin': 'pay',
               'pay_failure': failure_core}
    assert data == failure


@pytest.mark.openchannel('v1')
@pytest.mark.openchannel('v2')
def test_openchannel_hook_channel_type(node_factory, bitcoind):
    """openchannel hook should get a channel_type field.
    """
    opts = {'plugin': os.path.join(os.getcwd(), 'tests/plugins/openchannel_hook_accepter.py')}
    l1, l2 = node_factory.line_graph(2, opts=opts)

    if 'anchors/even' in only_one(l1.rpc.listpeerchannels()['channels'])['channel_type']['names']:
        l2.daemon.wait_for_log(r"plugin-openchannel_hook_accepter.py: accept by design: channel_type {'bits': \[12, 22\], 'names': \['static_remotekey/even', 'anchors/even'\]}")
    else:
        l2.daemon.wait_for_log(r"plugin-openchannel_hook_accepter.py: accept by design: channel_type {'bits': \[12\], 'names': \['static_remotekey/even'\]}")


def reverse_bitcoin_hash(hash_hex):
    """Convert Bitcoin hash between display format and wire format.

    Bitcoin hashes are stored in reverse byte order in the wire protocol
    compared to how they're displayed in RPC calls.
    """
    return ''.join(reversed([hash_hex[i:i + 2] for i in range(0, len(hash_hex), 2)]))


def test_bwatch_add_watch_creates_datastore_entry(node_factory, bitcoind):
    """Test that adding a watch creates a datastore entry"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)
    # Use an outpoint watch (scriptpubkey, outpoint, scid, blockdepth are the
    # four watch types; there is no standalone txid type).
    test_txid = "0" * 64
    test_outpoint = f"{test_txid}:0"
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=100)

    # Verify it's in the datastore
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])


def test_bwatch_multiple_owners_same_watch(node_factory, bitcoind):
    """Test that multiple owners can watch the same thing"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    test_txid = "1" * 64
    test_outpoint = f"{test_txid}:0"

    # Add watch with two different owners for the same outpoint
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=100)
    l1.rpc.addoutpointwatch(owner='wallet/p2tr/0', outpoint=test_outpoint, start_block=200)

    # Should still be one datastore entry (one outpoint, two owners)
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert sum(1 for d in ds['datastore'] if d['key'] == ['bwatch', 'outpoint', test_outpoint]) == 1


def test_bwatch_same_owner_adds_twice(node_factory, bitcoind):
    """Test that the same owner adding the same watch twice is idempotent"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    test_txid = "6" * 64
    test_outpoint = f"{test_txid}:0"

    # Add watch with start_block 100
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=100)

    # Add same watch again with different start_block
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=200)

    # Should log that owner already exists
    l1.daemon.wait_for_log(r'Owner wallet/p2wpkh/0 already watching')

    # Should still be just one datastore entry
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert sum(1 for d in ds['datastore'] if d['key'] == ['bwatch', 'outpoint', test_outpoint]) == 1

    # Removing once should delete the watch (only one owner, not two)
    l1.rpc.deloutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint)

    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert not any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])


def test_bwatch_remove_one_owner_keeps_watch(node_factory, bitcoind):
    """Test that removing one owner doesn't remove the watch if others remain"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    test_txid = "2" * 64
    test_outpoint = f"{test_txid}:0"

    # Add watch with two owners
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=100)
    l1.rpc.addoutpointwatch(owner='wallet/p2tr/0', outpoint=test_outpoint, start_block=100)

    # Remove first owner
    l1.rpc.deloutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint)

    # Watch should still exist (wallet/p2tr/0 is still watching)
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])


def test_bwatch_remove_last_owner_deletes_watch(node_factory, bitcoind):
    """Test that removing the last owner deletes the datastore entry"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    test_txid = "3" * 64
    test_outpoint = f"{test_txid}:0"

    # Add watch with one owner
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=100)

    # Verify it exists
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])

    # Remove the only owner
    l1.rpc.deloutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint)

    # Watch should be gone
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert not any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])


def test_bwatch_scriptpubkey_watch(node_factory, bitcoind):
    """Test scriptpubkey watch datastore operations"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # A simple P2PKH scriptpubkey — not used by the wallet (which uses P2WPKH/P2TR/P2SH-P2WPKH)
    test_spk = "76a914" + "00" * 20 + "88ac"
    expected_key = ['bwatch', 'scriptpubkey', test_spk]

    l1.rpc.addscriptpubkeywatch(owner='wallet/p2wpkh/0', scriptpubkey=test_spk, start_block=100)

    # Verify our specific key is in the datastore (wallet also has scriptpubkey entries)
    ds = l1.rpc.listdatastore(['bwatch', 'scriptpubkey'])
    assert any(d['key'] == expected_key for d in ds['datastore'])

    # Remove it
    l1.rpc.delscriptpubkeywatch(owner='wallet/p2wpkh/0', scriptpubkey=test_spk)

    ds = l1.rpc.listdatastore(['bwatch', 'scriptpubkey'])
    assert not any(d['key'] == expected_key for d in ds['datastore'])


def test_bwatch_outpoint_watch(node_factory, bitcoind):
    """Test outpoint watch datastore operations"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)
    test_txid = "4" * 64
    test_outpoint = f"{test_txid}:0"

    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=100)

    # Verify it's in the datastore (use any() since wallet may have its own outpoints)
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])

    # Remove it
    l1.rpc.deloutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint)

    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert not any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])


def test_bwatch_rescan_triggered_for_past_start_block(node_factory, bitcoind):
    """Test that adding a watch with start_block in the past triggers a rescan"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to fully sync to chain tip
    l1.daemon.wait_for_log(r'No block change')

    # Get current height (now bwatch is synced)
    info = l1.rpc.getinfo()
    current_height = info['blockheight']

    test_txid = "7" * 64
    test_outpoint = f"{test_txid}:0"

    # Add watch with start_block in the past (before current height)
    start_block = current_height - 5
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=start_block)

    # Should trigger a rescan
    l1.daemon.wait_for_log(rf'Starting rescan for outpoint watch: blocks {start_block}-{current_height}')

    # Rescan should complete
    l1.daemon.wait_for_log(r'Rescan complete')


def test_bwatch_no_rescan_for_future_start_block(node_factory, bitcoind):
    """Test that adding a watch with start_block in the future doesn't trigger rescan"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to sync
    wait_bwatch_caught_up(l1)

    info = l1.rpc.getinfo()
    current_height = info['blockheight']

    test_txid = "8" * 64
    test_outpoint = f"{test_txid}:0"

    # Add watch with start_block in the future
    future_block = current_height + 100
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=future_block)

    # Should NOT trigger a rescan - give it a moment then check logs
    import time
    time.sleep(0.5)

    # Check that no rescan was started for this watch
    assert not l1.daemon.is_in_log(rf'Starting rescan.*blocks.*{future_block}')


def test_bwatch_rescan_scriptpubkey(node_factory, bitcoind):
    """Test that scriptpubkey watches also trigger rescan"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to fully sync
    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    current_height = info['blockheight']

    test_spk = "76a914" + "11" * 20 + "88ac"
    start_block = current_height - 3

    l1.rpc.addscriptpubkeywatch(owner='wallet/p2wpkh/0', scriptpubkey=test_spk, start_block=start_block)

    l1.daemon.wait_for_log(rf'Starting rescan for scriptpubkey watch: blocks {start_block}-{current_height}')
    l1.daemon.wait_for_log(r'Rescan complete')


@pytest.mark.slow_test
def test_bwatch_scriptpubkey_watch_notifies_lightningd(node_factory, bitcoind):
    """Test that a matching scriptpubkey triggers watch_found to lightningd"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to fully sync
    wait_bwatch_caught_up(l1)

    # Get an address and its scriptpubkey
    addr = l1.rpc.newaddr('bech32')['bech32']
    addr_info = bitcoind.rpc.getaddressinfo(addr)
    scriptpubkey = addr_info['scriptPubKey']

    # Add a watch for this scriptpubkey with a wallet owner (p2wpkh uses keyindex 0 by default for newaddr)
    l1.rpc.addscriptpubkeywatch(owner='wallet/p2wpkh/0', scriptpubkey=scriptpubkey, start_block=100)

    # Send coins to that address (creates tx with matching scriptpubkey)
    bitcoind.rpc.sendtoaddress(addr, 0.01)
    bitcoind.generate_block(1)

    # Wait for bwatch to process the block and send watch_found notification
    l1.daemon.wait_for_log(r'watch_found at block', timeout=60)


def test_bwatch_outpoint_watch_notifies_lightningd(node_factory, bitcoind):
    """Test that spending a watched outpoint triggers watch_found to lightningd"""
    l1, l2 = node_factory.get_nodes(2, opts=[dict(BWATCH_OPTS), dict(BWATCH_OPTS)])

    # Wait for bwatch to be ready so wallet scriptpubkey watches are active
    # before we mine the funding block.
    l1.daemon.wait_for_log(r'No block change')
    l2.daemon.wait_for_log(r'No block change')

    # Fund l1 manually using listfunds to detect confirmation (bwatch populates
    # the outputs table via watch_found when the scriptpubkey watch fires).
    addr = l1.rpc.newaddr('bech32')['bech32']
    bitcoind.rpc.sendtoaddress(addr, 10.0)
    bitcoind.generate_block(1)
    wait_for(lambda: len(l1.rpc.listfunds()['outputs']) > 0, timeout=60)

    l1.connect(l2)
    l1.fundchannel(l2, 1_000_000)

    # Get the channel's funding outpoint (first channel has dbid 1)
    channels = l1.rpc.listpeerchannels(l2.info['id'])['channels']
    ch = only_one([c for c in channels if c['state'] == 'CHANNELD_NORMAL'])
    outpoint = f"{ch['funding_txid']}:{ch['funding_outnum']}"

    # channel/funding_spent/<dbid> is the real handler — the channel already
    # registered it, so addoutpointwatch may report "already watching"; either
    # way the watch exists and will fire when the funding is spent.
    l1.rpc.addoutpointwatch(owner='channel/funding_spent/1', outpoint=outpoint, start_block=100)

    txid = only_one(l1.rpc.close(l2.info['id'])['txids'])
    bitcoind.generate_block(1, wait_for_mempool=txid)

    l1.daemon.wait_for_log(r'watch_found at block', timeout=60)


@pytest.mark.slow_test
def test_bwatch_rescan_notifies_lightningd(node_factory, bitcoind):
    """Test that matches found during rescan also trigger watch_found"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Get an address
    addr = l1.rpc.newaddr('bech32')['bech32']
    addr_info = bitcoind.rpc.getaddressinfo(addr)
    scriptpubkey = addr_info['scriptPubKey']

    # Send coins FIRST (before adding the watch)
    bitcoind.rpc.sendtoaddress(addr, 0.01)
    bitcoind.generate_block(1)

    # Wait for bwatch to fully sync to the new block
    import time
    time.sleep(2)
    l1.daemon.wait_for_log(r'No block change')

    # Now get current height and add watch with start_block in the past
    info = l1.rpc.getinfo()
    start_block = info['blockheight'] - 1  # The block we just mined

    # Add watch - should trigger rescan and find the tx
    l1.rpc.addscriptpubkeywatch(owner='wallet/p2wpkh/0', scriptpubkey=scriptpubkey,
                                start_block=start_block)

    # Should trigger rescan
    l1.daemon.wait_for_log(r'Starting rescan')

    # Rescan should find the match and notify lightningd
    l1.daemon.wait_for_log(r'watch_found at block', timeout=60)


def test_bwatch_watches_persist_across_restart(node_factory, bitcoind):
    """Test that watches are restored from datastore after restart"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)
    test_txid = "5" * 64
    test_outpoint = f"{test_txid}:0"

    # Add an outpoint watch (persisted in bwatch datastore)
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint, start_block=500)

    # Restart the node
    l1.restart()

    # The watch should still be in the datastore after restart
    ds = l1.rpc.listdatastore(['bwatch', 'outpoint'])
    assert any(d['key'] == ['bwatch', 'outpoint', test_outpoint] for d in ds['datastore'])


def test_bwatch_reorg_1_block(node_factory, bitcoind):
    """Test bwatch handles a 1-block reorg correctly"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to initialize and sync to initial tip
    wait_bwatch_caught_up(l1)

    # Mine a few blocks to establish history
    bitcoind.generate_block(5)
    expected_height = bitcoind.rpc.getblockcount()
    # Wait for bwatch to fully catch up (important: bwatch must have the block
    # that will be reorged, otherwise it can't detect the reorg)
    l1.daemon.wait_for_log(rf'Added block {expected_height} to history', timeout=60)
    wait_for(lambda: any(e['key'][-1] == f"{expected_height:010d}"
                         for e in l1.rpc.listdatastore(['bwatch', 'block_history'])['datastore']),
             timeout=60)

    # Get the actual number of blocks bwatch has stored before reorg
    ds_before = l1.rpc.listdatastore(['bwatch', 'block_history'])
    blocks_before = len(ds_before['datastore'])

    # Get the hash of the last block (the one we'll reorg out)
    height = bitcoind.rpc.getblockcount()
    old_block_hash = bitcoind.rpc.getblockhash(height)
    common_ancestor_hash = bitcoind.rpc.getblockhash(height - 1)

    # Invalidate the last block (1-block reorg)
    bitcoind.rpc.invalidateblock(old_block_hash)

    # Mine 2 new blocks on the new chain
    bitcoind.generate_block(2)

    # bwatch should detect and handle the reorg
    l1.daemon.wait_for_log(r'Reorg detected', timeout=60)
    # Persisting rolled-forward blocks is async; don't assert immediately after
    # "Reorg detected" (see test_bwatch_reorg_2_blocks).
    l1.daemon.wait_for_log(r'No block change', timeout=60)

    # Verify bwatch's block history matches bitcoind's new chain
    new_height = bitcoind.rpc.getblockcount()
    # After reorg: removed 1 old block, added 2 new blocks, so net +1
    wait_for(lambda: len(l1.rpc.listdatastore(['bwatch', 'block_history'])['datastore'])
             == blocks_before + 1,
             timeout=60)

    ds = l1.rpc.listdatastore(['bwatch', 'block_history'])

    # Verify the common ancestor is still present with correct hash
    ancestor_entry = next((e for e in ds['datastore']
                          if e['key'][-1] == f"{height - 1:010d}"), None)
    assert ancestor_entry is not None
    # Decode the block record and verify hash matches
    assert reverse_bitcoin_hash(common_ancestor_hash) in str(ancestor_entry['hex'])

    # Verify the old block hash is not in datastore
    for entry in ds['datastore']:
        assert reverse_bitcoin_hash(old_block_hash) not in str(entry['hex'])

    # Verify the new tip matches bitcoind
    new_tip_hash = bitcoind.rpc.getblockhash(new_height)
    tip_entry = next((e for e in ds['datastore']
                     if e['key'][-1] == f"{new_height:010d}"), None)
    assert tip_entry is not None
    assert reverse_bitcoin_hash(new_tip_hash) in str(tip_entry['hex'])


@pytest.mark.slow_test
def test_bwatch_reorg_2_blocks(node_factory, bitcoind):
    """Test bwatch handles a 2-block reorg correctly"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to initialize
    wait_bwatch_caught_up(l1)

    # Mine some blocks
    bitcoind.generate_block(5)
    expected_height = bitcoind.rpc.getblockcount()
    l1.daemon.wait_for_log(rf'Added block {expected_height} to history')

    # Get the hash of block to reorg from (2 blocks back)
    height = bitcoind.rpc.getblockcount()
    old_block1_hash = bitcoind.rpc.getblockhash(height - 1)
    old_block2_hash = bitcoind.rpc.getblockhash(height)
    common_ancestor_hash = bitcoind.rpc.getblockhash(height - 2)

    # Invalidate to cause 2-block reorg
    bitcoind.rpc.invalidateblock(old_block1_hash)

    # Mine longer chain
    bitcoind.generate_block(4)
    time.sleep(2)

    # bwatch should detect and handle the reorg
    l1.daemon.wait_for_log(r'Reorg detected', timeout=60)
    # Wait for bwatch to finish processing the new chain
    l1.daemon.wait_for_log(r'No block change')

    # Verify bwatch's block history matches bitcoind's new chain
    new_height = bitcoind.rpc.getblockcount()

    # Check that bwatch has correct number of blocks (from its start height, not genesis)
    initial_height = 101  # regtest starts at this height
    expected_blocks = new_height - initial_height + 1

    # Wait for datastore to be fully updated
    wait_for(lambda: len(l1.rpc.listdatastore(['bwatch', 'block_history'])['datastore']) == expected_blocks, timeout=60)

    ds = l1.rpc.listdatastore(['bwatch', 'block_history'])

    # Verify the common ancestor is still present with correct hash
    ancestor_entry = next((e for e in ds['datastore']
                          if e['key'][-1] == f"{height - 2:010d}"), None)
    assert ancestor_entry is not None
    assert reverse_bitcoin_hash(common_ancestor_hash) in str(ancestor_entry['hex'])

    # Verify the old block hashes are not in datastore
    for entry in ds['datastore']:
        assert reverse_bitcoin_hash(old_block1_hash) not in str(entry['hex'])
        assert reverse_bitcoin_hash(old_block2_hash) not in str(entry['hex'])

    # Verify the new tip matches bitcoind
    new_tip_hash = bitcoind.rpc.getblockhash(new_height)
    tip_entry = next((e for e in ds['datastore']
                     if e['key'][-1] == f"{new_height:010d}"), None)
    assert tip_entry is not None
    assert reverse_bitcoin_hash(new_tip_hash) in str(tip_entry['hex'])


def test_bwatch_reorg_long_chain(node_factory, bitcoind):
    """Test bwatch handles a longer reorg (5+ blocks)"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to initialize and sync to initial tip
    wait_bwatch_caught_up(l1)

    # Mine 10 blocks and wait for bwatch to fully catch up
    bitcoind.generate_block(10)
    expected_height = bitcoind.rpc.getblockcount()
    l1.daemon.wait_for_log(rf'Added block {expected_height} to history')

    # Reorg 5 blocks - save hashes of blocks that will be reorged out
    height = bitcoind.rpc.getblockcount()
    common_ancestor_height = height - 5
    common_ancestor_hash = bitcoind.rpc.getblockhash(common_ancestor_height)
    old_hashes = [bitcoind.rpc.getblockhash(h)
                  for h in range(common_ancestor_height + 1, height + 1)]

    reorg_from_hash = bitcoind.rpc.getblockhash(
        common_ancestor_height + 1)
    bitcoind.rpc.invalidateblock(reorg_from_hash)

    # Mine longer replacement chain
    bitcoind.generate_block(8)
    time.sleep(3)

    # Should handle the deep reorg
    l1.daemon.wait_for_log(r'Reorg detected')

    # Verify bwatch's block history matches bitcoind's new chain
    new_height = bitcoind.rpc.getblockcount()

    # Wait for bwatch to fully sync to the new chain height
    # bwatch stores blocks from initial height (101), not genesis
    initial_height = 101  # regtest starts at this height
    expected_blocks = new_height - initial_height + 1
    wait_for(lambda: len(l1.rpc.listdatastore(['bwatch', 'block_history'])['datastore']) == expected_blocks)

    ds = l1.rpc.listdatastore(['bwatch', 'block_history'])

    # Check that bwatch has correct number of blocks
    assert len(ds['datastore']) == expected_blocks

    # Verify the common ancestor is still present with correct hash
    ancestor_entry = next((e for e in ds['datastore']
                          if e['key'][-1] == f"{common_ancestor_height:010d}"),
                          None)
    assert ancestor_entry is not None
    assert reverse_bitcoin_hash(common_ancestor_hash) in str(ancestor_entry['hex'])

    # Verify none of the old block hashes are in datastore
    for entry in ds['datastore']:
        for old_hash in old_hashes:
            assert reverse_bitcoin_hash(old_hash) not in str(entry['hex'])

    # Verify the new tip matches bitcoind
    new_tip_hash = bitcoind.rpc.getblockhash(new_height)
    tip_entry = next((e for e in ds['datastore']
                     if e['key'][-1] == f"{new_height:010d}"), None)
    assert tip_entry is not None
    assert reverse_bitcoin_hash(new_tip_hash) in str(tip_entry['hex'])


@pytest.mark.slow_test
def test_bwatch_reorg_at_startup(node_factory, bitcoind):
    """Test bwatch handles reorg that happened while node was down"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to initialize and fully sync
    wait_bwatch_caught_up(l1)

    bitcoind.generate_block(5)
    expected_height = bitcoind.rpc.getblockcount()
    # Wait for bwatch to catch up to these new blocks
    l1.daemon.wait_for_log(rf'Added block {expected_height} to history', timeout=60)

    # Get block hash before stopping
    height = bitcoind.rpc.getblockcount()
    reorg_from_hash = bitcoind.rpc.getblockhash(height - 2)

    # Stop the node
    l1.stop()

    # Cause a reorg while node is down
    bitcoind.rpc.invalidateblock(reorg_from_hash)
    bitcoind.generate_block(5)

    # Restart the node
    l1.start()

    # bwatch should detect the chain changed and handle reorg during catch-up
    # (reorg detection happens during catch-up, before "initialized" message)
    l1.daemon.wait_for_log(r'Reorg detected', timeout=60)

    # Wait for it to finish syncing
    l1.daemon.wait_for_log(r'No block change')

    # Verify the node is tracking the correct chain
    info = l1.rpc.getinfo()
    assert info['blockheight'] == bitcoind.rpc.getblockcount()


@pytest.mark.slow_test
def test_bwatch_block_history_rollback(node_factory, bitcoind):
    """Test that block history is correctly rolled back during reorg"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to fully sync
    wait_bwatch_caught_up(l1)

    # Mine blocks
    bitcoind.generate_block(5)
    expected_height = bitcoind.rpc.getblockcount()

    # Wait for bwatch to process the new blocks
    l1.daemon.wait_for_log(rf'Added block {expected_height} to history', timeout=60)

    # Check block history exists in datastore
    initial_height = 101  # regtest starts at this height
    expected_initial_blocks = expected_height - initial_height + 1
    wait_for(lambda: len(l1.rpc.listdatastore(['bwatch', 'block_history'])['datastore']) == expected_initial_blocks, timeout=60)

    ds = l1.rpc.listdatastore(['bwatch', 'block_history'])
    initial_count = len(ds['datastore'])
    # bwatch stores blocks from its start height (101), so we should have at least 5 new blocks
    assert initial_count >= 5

    # Cause a 3-block reorg - save hashes of blocks that will be reorged
    height = bitcoind.rpc.getblockcount()
    common_ancestor_height = height - 3
    common_ancestor_hash = bitcoind.rpc.getblockhash(common_ancestor_height)
    old_hashes = [bitcoind.rpc.getblockhash(h)
                  for h in range(common_ancestor_height + 1, height + 1)]

    reorg_from_hash = bitcoind.rpc.getblockhash(
        common_ancestor_height + 1)
    bitcoind.rpc.invalidateblock(reorg_from_hash)
    bitcoind.generate_block(5)

    # Verify reorg was handled
    l1.daemon.wait_for_log(r'Reorg detected', timeout=60)
    # Wait for bwatch to finish syncing to the new chain
    l1.daemon.wait_for_log(r'No block change')

    # Verify block history after reorg
    ds = l1.rpc.listdatastore(['bwatch', 'block_history'])
    new_height = bitcoind.rpc.getblockcount()

    # Should have correct number of blocks (from its start height, not genesis)
    initial_height = 101  # regtest starts at this height
    expected_blocks = new_height - initial_height + 1
    assert len(ds['datastore']) == expected_blocks

    # Verify the common ancestor is still present with correct hash
    ancestor_entry = next((e for e in ds['datastore']
                          if e['key'][-1] == f"{common_ancestor_height:010d}"),
                          None)
    assert ancestor_entry is not None
    assert reverse_bitcoin_hash(common_ancestor_hash) in str(ancestor_entry['hex'])

    # Verify old block hashes are not present
    for entry in ds['datastore']:
        for old_hash in old_hashes:
            assert reverse_bitcoin_hash(old_hash) not in str(entry['hex'])

    # Verify all blocks from common ancestor to tip match bitcoind
    for h in range(common_ancestor_height, new_height + 1):
        expected_hash = bitcoind.rpc.getblockhash(h)
        block_entry = next((e for e in ds['datastore']
                           if e['key'][-1] == f"{h:010d}"), None)
        assert block_entry is not None
        assert reverse_bitcoin_hash(expected_hash) in str(block_entry['hex'])


def test_bwatch_spk_watch_reorg_demotes_outputs(node_factory, bitcoind):
    """A reorg that disconnects a deposit's block must undo the confirmation:
    the wallet's scriptpubkey watch_revert handler demotes the rows in
    our_outputs/our_txs to unconfirmed (it must not delete them, or state
    like reservations would be lost), matching the legacy output demoted
    via its blocks FK.  The funds show as unconfirmed until the tx
    confirms again.
    """
    l1 = node_factory.get_node(options=BWATCH_OPTS)
    wait_bwatch_caught_up(l1)

    addr = l1.rpc.newaddr('bech32')['bech32']
    txid = bitcoind.rpc.sendtoaddress(addr, 1.0)
    bitcoind.generate_block(1, wait_for_mempool=txid)
    deposit_height = bitcoind.rpc.getblockcount()

    # The perennial wallet scriptpubkey watch discovers the deposit.
    wait_for(lambda: len(l1.rpc.listfunds()['outputs']) == 1)
    output = only_one(l1.rpc.listfunds()['outputs'])
    assert output['txid'] == txid
    assert output['status'] == 'confirmed'
    assert output['blockheight'] == deposit_height
    assert output['amount_msat'] == 100_000_000_000

    assert l1.db_query('SELECT blockheight, spendheight FROM our_outputs') \
        == [{'blockheight': deposit_height, 'spendheight': None}]
    assert (l1.db_query('SELECT blockheight FROM our_txs')
            == [{'blockheight': deposit_height}])
    assert l1.db_query('SELECT COUNT(*) AS c FROM outputs')[0]['c'] == 1

    # bwatch must have observed the deposit block before we reorg it away:
    # if it's height-based fetch grabs the replacement block instead, it never
    # sees a reorg.
    l1.daemon.wait_for_log(rf'Added block {deposit_height} to history', timeout=60)

    # Reorg the deposit block away.  Deprioritize the returned mempool tx
    # (same trick as simple_reorg) so the replacement blocks don't just
    # re-confirm it.
    bitcoind.rpc.invalidateblock(bitcoind.rpc.getblockhash(deposit_height))
    memp = bitcoind.rpc.getrawmempool()
    assert txid in memp
    for t in memp:
        bitcoind.rpc.prioritisetransaction(t, None, -1000000)
    bitcoind.generate_block(2)

    l1.daemon.wait_for_log(r'Reorg detected', timeout=60)

    # watch_revert demotes the discovered output and its tx to unconfirmed
    # (the 0 sentinel); the rows survive, keeping reservations and close
    # metadata intact.  The legacy mirror row is demoted the same way by
    # the blocks FK when chaintopology removes the block.
    wait_for(lambda: l1.db_query('SELECT blockheight, spendheight FROM our_outputs')
             == [{'blockheight': 0, 'spendheight': None}])
    wait_for(lambda: l1.db_query('SELECT blockheight FROM our_txs')
             == [{'blockheight': 0}])
    wait_for(lambda: l1.db_query('SELECT confirmation_height AS h FROM outputs')
             == [{'h': None}])
    assert only_one(l1.rpc.listfunds()['outputs'])['status'] == 'unconfirmed'

    # Re-confirm the same tx on the new chain: the (still armed) perennial
    # watch rediscovers it at its new height.
    for t in memp:
        bitcoind.rpc.prioritisetransaction(t, None, 1000000)
    bitcoind.generate_block(1, wait_for_mempool=txid)
    new_height = bitcoind.rpc.getblockcount()
    assert new_height != deposit_height

    # The demoted row is still listed (unconfirmed), so wait for the
    # re-confirmation to promote it rather than for it to appear.
    wait_for(lambda: only_one(l1.rpc.listfunds()['outputs'])['status'] == 'confirmed')
    output = only_one(l1.rpc.listfunds()['outputs'])
    assert output['txid'] == txid
    assert output['blockheight'] == new_height

    assert l1.db_query('SELECT blockheight, spendheight FROM our_outputs') \
        == [{'blockheight': new_height, 'spendheight': None}]
    assert (l1.db_query('SELECT blockheight FROM our_txs')
            == [{'blockheight': new_height}])

    # Coin movements are append-only across the reorg: the re-confirmed
    # deposit must be deduplicated, not recorded twice.
    assert l1.db_query('SELECT COUNT(*) AS c FROM chain_moves')[0]['c'] == 1


@pytest.mark.slow_test
def test_bwatch_listwatch(node_factory, bitcoind):
    """Test that listwatch RPC returns all active watches"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Add an outpoint watch — clearly not a real UTXO.
    test_outpoint_a_txid = "a" * 64
    test_outpoint_a = f"{test_outpoint_a_txid}:0"
    l1.rpc.addoutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint_a, start_block=100)

    # Add a P2PKH scriptpubkey watch — not used by the wallet (P2WPKH/P2TR/P2SH-P2WPKH only).
    test_scriptpubkey = "76a914" + "b" * 40 + "88ac"
    l1.rpc.addscriptpubkeywatch(owner='wallet/p2tr/0', scriptpubkey=test_scriptpubkey, start_block=200)

    # Add a second outpoint watch
    test_outpoint_c_txid = "c" * 64
    test_outpoint_c = f"{test_outpoint_c_txid}:1"
    l1.rpc.addoutpointwatch(owner='wallet/p2sh_p2wpkh/0', outpoint=test_outpoint_c, start_block=150)

    # Add a second owner to the first outpoint watch
    l1.rpc.addoutpointwatch(owner='wallet/p2tr/0', outpoint=test_outpoint_a, start_block=50)

    # The wallet registers its own scriptpubkey watches at startup, and on a
    # slow machine that registration can land at any point during the test,
    # so a total-count baseline races it.  Count only this test's watches,
    # which no background registration can perturb.
    def our_watches(watches):
        return [w for w in watches
                if w.get('outpoint') in (test_outpoint_a, test_outpoint_c)
                or w.get('scriptpubkey') == test_scriptpubkey]

    result = l1.rpc.listwatch()
    watches = result['watches']

    # 3 unique watches: the two adds for the same outpoint merged into one
    assert len(our_watches(watches)) == 3

    # Find each test watch by its unique identifier
    outpoint_a_watch = next((w for w in watches if w.get('outpoint') == test_outpoint_a), None)
    scriptpubkey_watch = next((w for w in watches if w.get('scriptpubkey') == test_scriptpubkey), None)
    outpoint_c_watch = next((w for w in watches if w.get('outpoint') == test_outpoint_c), None)

    # Verify first outpoint watch (two owners, start_block is the minimum)
    assert outpoint_a_watch is not None
    assert outpoint_a_watch['start_block'] == 50  # minimum of 100 and 50
    assert len(outpoint_a_watch['owners']) == 2
    assert 'wallet/p2wpkh/0' in outpoint_a_watch['owners']
    assert 'wallet/p2tr/0' in outpoint_a_watch['owners']

    # Verify scriptpubkey watch
    assert scriptpubkey_watch is not None
    assert scriptpubkey_watch['start_block'] == 200
    assert len(scriptpubkey_watch['owners']) == 1
    assert scriptpubkey_watch['owners'][0] == 'wallet/p2tr/0'

    # Verify second outpoint watch
    assert outpoint_c_watch is not None
    assert outpoint_c_watch['start_block'] == 150
    assert len(outpoint_c_watch['owners']) == 1
    assert outpoint_c_watch['owners'][0] == 'wallet/p2sh_p2wpkh/0'

    # Remove one owner from first outpoint watch — watch itself should remain
    l1.rpc.deloutpointwatch(owner='wallet/p2wpkh/0', outpoint=test_outpoint_a)

    watches = l1.rpc.listwatch()['watches']
    assert len(our_watches(watches)) == 3
    outpoint_a_watch = next(w for w in watches if w.get('outpoint') == test_outpoint_a)
    assert len(outpoint_a_watch['owners']) == 1
    assert outpoint_a_watch['owners'][0] == 'wallet/p2tr/0'

    # Remove the last owner — outpoint watch should disappear entirely
    l1.rpc.deloutpointwatch(owner='wallet/p2tr/0', outpoint=test_outpoint_a)

    watches = l1.rpc.listwatch()['watches']
    assert len(our_watches(watches)) == 2
    assert not any(w.get('outpoint') == test_outpoint_a for w in watches)


# =============================================================================
# Blockdepth watch tests
# =============================================================================

def test_bwatch_blockdepth_watch_creates_datastore_entry(node_factory, bitcoind):
    """Test that adding a blockdepth watch creates a datastore entry"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    # Wait for bwatch to sync
    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    start_block = info['blockheight']

    owner = "channel/funding_depth/999"
    l1.rpc.addblockdepthwatch(owner=owner, start_block=start_block)

    # Blockdepth watches are stored under ['bwatch', 'blockdepth', <start_block>]
    ds = l1.rpc.listdatastore(['bwatch', 'blockdepth'])
    blockdepth_keys = [d.get('key') for d in ds['datastore'] if d.get('key', [])[:2] == ['bwatch', 'blockdepth']]
    assert any(
        k[-1] == str(start_block) for k in blockdepth_keys
    ), f"Expected blockdepth watch for start_block {start_block}, got keys: {blockdepth_keys}"

    # Also verify via listwatch
    watches = l1.rpc.listwatch()['watches']
    bdw = [w for w in watches if w.get('type') == 'blockdepth' and owner in w.get('owners', [])]
    assert len(bdw) == 1, f"Expected one blockdepth watch with owner {owner}, got: {watches}"
    assert bdw[0]['start_block'] == start_block


def test_bwatch_blockdepth_watch_remove(node_factory, bitcoind):
    """Test that deleting a blockdepth watch removes it from the datastore"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    start_block = info['blockheight']

    owner = f"channel/funding_depth/888"
    l1.rpc.addblockdepthwatch(owner=owner, start_block=start_block)

    # Verify it's present
    watches = l1.rpc.listwatch()['watches']
    assert any(owner in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')

    # Delete it
    l1.rpc.delblockdepthwatch(owner=owner, start_block=start_block)

    watches = l1.rpc.listwatch()['watches']
    assert not any(owner in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')


def test_bwatch_blockdepth_watch_multiple_owners(node_factory, bitcoind):
    """Test that multiple owners can share a blockdepth watch at the same start_block"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    start_block = info['blockheight']

    owner_a = "channel/funding_depth/777"
    owner_b = "channel/funding_depth/778"

    l1.rpc.addblockdepthwatch(owner=owner_a, start_block=start_block)
    l1.rpc.addblockdepthwatch(owner=owner_b, start_block=start_block)

    watches = l1.rpc.listwatch()['watches']
    bdw = [w for w in watches if w.get('type') == 'blockdepth'
           and (owner_a in w.get('owners', []) or owner_b in w.get('owners', []))]
    # Both owners may share one watch entry or appear in separate entries depending
    # on whether bwatch merges same-start_block watches; either way both owners present.
    all_owners = [o for w in bdw for o in w.get('owners', [])]
    assert owner_a in all_owners
    assert owner_b in all_owners

    # Removing one owner keeps the watch (the other remains)
    l1.rpc.delblockdepthwatch(owner=owner_a, start_block=start_block)
    watches = l1.rpc.listwatch()['watches']
    assert not any(owner_a in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')
    assert any(owner_b in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')

    # Removing the last owner deletes the entry entirely
    l1.rpc.delblockdepthwatch(owner=owner_b, start_block=start_block)
    watches = l1.rpc.listwatch()['watches']
    assert not any(owner_b in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')


@pytest.mark.slow_test
def test_bwatch_blockdepth_watch_fires_each_block(node_factory, bitcoind):
    """Test that a blockdepth watch fires watch_found for every block >= start_block"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    start_block = info['blockheight'] + 1  # watch starts at the next block

    # Use a channel/funding_depth/ owner so watchman dispatches it
    owner = "channel/funding_depth/42"
    l1.rpc.addblockdepthwatch(owner=owner, start_block=start_block)

    # Mine the block that triggers the watch
    bitcoind.generate_block(1)

    # watch_found (blockdepth) should be logged — depth==1 at start_block
    l1.daemon.wait_for_log(r'watch_found at block.*blockdepth', timeout=60)

    # Mine another block — the watch fires again (it fires every block until deleted)
    bitcoind.generate_block(1)
    l1.daemon.wait_for_log(r'watch_found at block.*blockdepth', timeout=60)

    # Clean up
    l1.rpc.delblockdepthwatch(owner=owner, start_block=start_block)


@pytest.mark.slow_test
def test_bwatch_blockdepth_watch_persists_across_restart(node_factory, bitcoind):
    """Test that a blockdepth watch survives a node restart"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    start_block = info['blockheight']

    owner = "channel/funding_depth/55"
    l1.rpc.addblockdepthwatch(owner=owner, start_block=start_block)

    # Verify present before restart
    watches = l1.rpc.listwatch()['watches']
    assert any(owner in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')

    l1.restart()
    l1.daemon.wait_for_log(r'No block change')

    # Watch should be reloaded from bwatch's datastore after restart
    watches = l1.rpc.listwatch()['watches']
    assert any(owner in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')

    # Clean up
    l1.rpc.delblockdepthwatch(owner=owner, start_block=start_block)


def test_bwatch_blockdepth_watch_no_fire_before_start_block(node_factory, bitcoind):
    """Test that a blockdepth watch with a future start_block doesn't fire early"""
    l1 = node_factory.get_node(options=BWATCH_OPTS)

    l1.daemon.wait_for_log(r'No block change')

    info = l1.rpc.getinfo()
    # Set start_block well in the future so it cannot fire during this test
    future_start = info['blockheight'] + 1000

    owner = "channel/funding_depth/11"
    l1.rpc.addblockdepthwatch(owner=owner, start_block=future_start)

    # Mine a block — watch must NOT fire (start_block is 1000 blocks away)
    bitcoind.generate_block(1)
    import time
    time.sleep(1)

    # No blockdepth watch_found should have been logged for our start_block
    assert not l1.daemon.is_in_log(
        rf'watch_found at block.*blockdepth.*{future_start}'
    )

    # Verify watch is still present
    watches = l1.rpc.listwatch()['watches']
    assert any(owner in w.get('owners', []) for w in watches if w.get('type') == 'blockdepth')

    # Clean up
    l1.rpc.delblockdepthwatch(owner=owner, start_block=future_start)


def test_command_collision(node_factory):
    """We add a new method with the inline plugin. Then try to register the same
    method with another dynamic plugin. lightningd should report back a name
    collision."""

    def some_plugin(plugin):
        @plugin.method("myrpcmethod")
        def on_mymethod(plugin):
            return {}

    l1 = node_factory.get_node(inline_plugin=some_plugin)

    # try register plugin with "myrpcmethod" collision
    with pytest.raises(
        RpcError, match="a method with that name is already registered by plugin"
    ):
        l1.rpc.plugin_start(
            plugin=os.path.join(os.getcwd(), "tests/plugins/method_collision.py")
        )

    # try register plugin with "getinfo" method which is builtin
    with pytest.raises(
        RpcError, match="a builtin method with that name is already registered"
    ):
        l1.rpc.plugin_start(
            plugin=os.path.join(os.getcwd(), "tests/plugins/builtin_collision.py")
        )


def test_huge_log_entry(node_factory):
    """A single log entry larger than any stack buffer must not crash us.

    log_to_files() used to size its buffer with a variable-length array
    derived from the entry length, so a caller which could influence that
    length could run the stack out.  Nothing bounds an entry: a plugin can
    hand us one of any size, which is what this drives.
    """
    plugin_path = os.path.join(os.getcwd(), 'tests/plugins/hugelog.py')
    l1 = node_factory.get_node(options={'plugin': plugin_path})

    assert l1.rpc.call('hugelog', {'bytelen': 8 * 1024 * 1024})['logged'] == 8 * 1024 * 1024

    # Still alive, and still answering.
    assert l1.rpc.getinfo()['id'] == l1.info['id']


def test_peer_storage_refresh_three_peers(node_factory, bitcoind):
    """Channel changes must refresh two of three peer-storage backups."""
    l1, l2, l3, l4 = node_factory.get_nodes(
        4, opts={'may_reconnect': True, 'dev-no-reconnect': None})
    storage_peers = (l2, l3, l4)
    key = ['chanbackup', 'peers', l1.info['id']]

    def stored_backup(node):
        entries = node.rpc.listdatastore(key).get('datastore', [])
        return entries[0]['hex'] if entries else ''

    for peer in storage_peers:
        # The receiver loads its placeholder from the datastore on start.
        peer.rpc.datastore(key, hex='')
        peer.restart()
        l1.rpc.connect(peer.info['id'], 'localhost', peer.port)

    wait_for(lambda: all(stored_backup(peer) for peer in storage_peers))
    time.sleep(2.0)
    before = [stored_backup(peer) for peer in storage_peers]
    assert all(before)

    # Open with an existing storage peer, keeping exactly three eligible
    # backup recipients; a new destination would add a fourth.
    l1.openchannel(l2, wait_for_announce=False)
    assert any(ch['peer_id'] == l2.info['id']
               for ch in l1.rpc.listpeerchannels()['channels'])

    def num_changed():
        return sum(stored_backup(p) != b
                   for p, b in zip(storage_peers, before))

    wait_for(lambda: num_changed() >= 2)
    after = [stored_backup(peer) for peer in storage_peers]
    assert all(after)


def test_peer_storage_retrieval_and_limit(node_factory):
    """peer_storage_retrieval must be sent even without option_provide_storage,
    and outgoing peer_storage must enforce the 65531-byte BOLT #1 cap."""
    l1, l2, l3 = node_factory.get_nodes(
        3,
        opts=[
            {"may_reconnect": True, "dev-no-reconnect": None},
            {"dev-force-features": "-43"},
            {},
        ],
    )

    # Seed l1's datastore with a backup for l2 and restart so chanbackup loads it.
    l1.rpc.datastore(["chanbackup", "peers", l2.info["id"]], hex="01020304")
    l1.restart()

    # l2 does not offer OPT_PROVIDE_STORAGE, yet l1 must send its stored backup.
    l2.rpc.connect(l1.info["id"], "localhost", l1.port)
    l1.daemon.wait_for_log(r"peer_out WIRE_PEER_STORAGE_RETRIEVAL")
    l2.daemon.wait_for_log(r"peer_in WIRE_PEER_STORAGE_RETRIEVAL")

    # Oversized local backup (> 65531 bytes) must not be sent on peer_connected.
    scb_path = os.path.join(l1.daemon.lightning_dir, TEST_NETWORK, "emergency.recover")
    os.chmod(scb_path, 0o600)
    with open(scb_path, "wb") as f:
        f.write(b"\x00" * 65532)
    os.chmod(scb_path, 0o400)

    l1.rpc.connect(l3.info["id"], "localhost", l3.port)
    l1.daemon.wait_for_log(
        r"Peer backup would be 65532 bytes\.  That is too large: disabling peer backups!"
    )
    assert not l3.daemon.is_in_log(r"peer_in WIRE_PEER_STORAGE\b")

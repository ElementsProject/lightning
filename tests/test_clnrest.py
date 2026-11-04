from fixtures import *  # noqa: F401,F403
from pyln.testing.utils import RUST, TEST_NETWORK, wait_for, RpcError
from pyln.client import Millisatoshi
import requests
from pathlib import Path
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import socketio
import time
import pytest
import json
import os
import re

# Skip the entire module if we don't have Rust.
pytestmark = pytest.mark.skipif(
    not RUST,
    reason='RUST is not enabled; skipping Rust-dependent tests'
)


def http_session_with_retry():
    # All requests are done after matching "REST server running" in the log,
    # but there may be a 'small' lag between that message in the log and the
    # web server really available for incoming requests.  So we use an http
    # session to retry several times the requests.
    http_session = requests.Session()
    retry = Retry(connect=10, backoff_factor=0.5)
    adapter = HTTPAdapter(max_retries=retry)
    http_session.mount('https://', adapter)
    http_session.mount('http://', adapter)
    return http_session


def test_no_auto_start(node_factory):
    """Ensure that we do not start clnrest unless a `clnrest-port` is configured."""
    l1 = node_factory.get_node()
    # This might happen really early!
    l1.daemon.logsearch_start = 0
    assert [p for p in l1.rpc.plugin('list')['plugins'] if 'clnrest' in p['name']] == []
    assert l1.daemon.is_in_log(r'plugin-clnrest: Killing plugin: disabled itself at init: `clnrest-port` option is not configured')


def test_self_signed_certificates(node_factory):
    """Test that self-signed certificates have `clnrest-host` IP in Subject Alternative Name."""
    rest_port = str(node_factory.get_unused_port())
    rest_host = '127.0.0.1'
    base_url = f'https://{rest_host}:{rest_port}'
    l1 = node_factory.get_node(options={'disable-plugin': 'cln-grpc',
                                        'clnrest-port': rest_port,
                                        'clnrest-host': rest_host})
    # This might happen really early!
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log(r'plugin-clnrest: REST server running at ' + base_url)
    ca_cert = Path(l1.daemon.lightning_dir) / TEST_NETWORK / 'ca.pem'

    http_session = http_session_with_retry()
    response = http_session.get(base_url + '/v1/list-methods', verify=ca_cert)
    assert response.status_code == 200


def test_uses_grpc_plugin_certificates(node_factory):
    """Test that clnrest reuses `cln-grpc` plugin certificates if available.
    Defaults:
    - clnrest-protocol: https
    """
    rest_host = 'localhost'
    grpc_port = str(node_factory.get_unused_port())
    rest_port = str(node_factory.get_unused_port())
    l1 = node_factory.get_node(options={'grpc-port': grpc_port, 'clnrest-host': rest_host, 'clnrest-port': rest_port})
    base_url = f'https://{rest_host}:{rest_port}'
    # This might happen really early!
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_logs([r'serving grpc on',
                             r'plugin-clnrest: REST server running at ' + base_url])
    ca_cert = Path(l1.daemon.lightning_dir) / TEST_NETWORK / 'ca.pem'
    http_session = http_session_with_retry()
    response = http_session.get(base_url + '/v1/list-methods', verify=ca_cert)
    assert response.status_code == 200


def test_generate_certificate(node_factory):
    """Test whether we correctly generate the certificates."""
    # when `clnrest-protocol` is `http`, certs are not generated at `clnrest-certs` path
    rest_port = str(node_factory.get_unused_port())
    rest_protocol = 'http'
    rest_certs = node_factory.directory + '/clnrest-certs'
    l1 = node_factory.get_node(options={'clnrest-port': rest_port,
                                        'clnrest-protocol': rest_protocol,
                                        'clnrest-certs': rest_certs})

    assert not Path(rest_certs).exists()

    # node l1 not started
    rest_port = str(node_factory.get_unused_port())
    rest_certs = node_factory.directory + '/clnrest-certs'
    l1 = node_factory.get_node(options={'clnrest-port': rest_port,
                                        'clnrest-certs': rest_certs}, start=False)
    rest_certs_path = Path(rest_certs)
    files = [rest_certs_path / f for f in [
        'ca.pem',
        'ca-key.pem',
        'client.pem',
        'client-key.pem',
        'server-key.pem',
        'server.pem',
    ]]

    # before starting no files exist.
    assert [f.exists() for f in files] == [False] * len(files)

    # certificates generated at startup
    l1.start()
    wait_for(lambda: [f.exists() for f in files] == [True] * len(files))

    # the files exist, restarting should not change them
    contents = [f.read_bytes() for f in files]
    l1.restart()
    assert contents == [f.read_bytes() for f in files]

    # remove client.pem file, so all certs are regenerated at restart
    files[2].unlink()
    l1.restart()
    wait_for(lambda: [f.exists() for f in files] == [True] * len(files))
    contents_1 = [f.read_bytes() for f in files]
    assert [c[0] != c[1] for c in zip(contents, contents_1)] == [True] * len(files)

    # remove client-key.pem file, so all certs are regenerated at restart
    files[3].unlink()
    l1.restart()
    wait_for(lambda: [f.exists() for f in files] == [True] * len(files))
    contents_2 = [f.read_bytes() for f in files]
    assert [c[0] != c[1] for c in zip(contents, contents_2)] == [True] * len(files)


def start_node_with_clnrest(node_factory, plugin=None, protocol='https'):
    """Start a node with the clnrest plugin, whose options are the default options.
    Return:
    - the node,
    - the base url and
    - the certificate authority path used for the self-signed certificates."""
    rest_port = str(node_factory.get_unused_port())
    rest_certs = node_factory.directory + '/clnrest-certs'
    options = {'clnrest-port': rest_port, 'clnrest-certs': rest_certs,
               'clnrest-protocol': protocol}
    if plugin is not None:
        options['plugin'] = plugin
    l1 = node_factory.get_node(options=options)
    base_url = f'{protocol}://127.0.0.1:' + rest_port
    # This might happen really early!
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log(r'plugin-clnrest: REST server running at ' + base_url)
    ca_cert = Path(rest_certs) / 'ca.pem'
    return l1, base_url, ca_cert


def test_list_methods(node_factory):
    """Test GET request on `/v1/list-methods` end point with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # /v1/list-methods
    http_session = http_session_with_retry()
    response = http_session.get(base_url + '/v1/list-methods', verify=ca_cert)
    assert response.status_code == 200
    assert response.text.find('getinfo') > 0


def test_unknown_method(node_factory):
    """Test GET request error on `/v1/unknown-get` end point with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    rune = l1.rpc.createrune()['rune']
    response = http_session.get(base_url + '/v1/unknown-get', headers={'Rune': rune}, verify=ca_cert)
    assert response.status_code == 405
    assert response.json()['code'] == -32601
    assert response.json()['message'] == "Path invalid, http_method must be POST for CLN methods"

    """Test POST request error on `/v1/unknown-post` end point."""
    response = http_session.post(base_url + '/v1/unknown-post', headers={'Rune': rune}, verify=ca_cert)
    assert response.status_code == 404
    assert response.json()['code'] == -32601
    assert response.json()['message'] == "Unknown command 'unknown-post'"


def test_rpc_method(node_factory):
    """Test POST requests on `/v1/<rpc_method>` end points with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    # /v1/getinfo no rune provided in header of the request
    response = http_session.post(base_url + '/v1/getinfo', verify=ca_cert)
    assert response.status_code == 403
    assert response.json()['code'] == 1501
    assert response.json()['message'] == 'Not authorized: Missing rune'

    # /v1/getinfo with a rune which doesn't authorized getinfo method
    rune_no_getinfo = l1.rpc.createrune(restrictions=[["method/getinfo"]])['rune']
    response = http_session.post(base_url + '/v1/getinfo', headers={'Rune': rune_no_getinfo},
                                 verify=ca_cert)
    assert response.status_code == 401
    assert response.json()['code'] == 1502
    assert response.json()['message'] == 'Not permitted: method is equal to getinfo'

    # /v1/getinfo with a correct rune
    rune_getinfo = l1.rpc.createrune(restrictions=[["method=getinfo"]])['rune']
    response = http_session.post(base_url + '/v1/getinfo', headers={'Rune': rune_getinfo},
                                 verify=ca_cert)
    assert response.status_code == 201
    assert response.json()['id'] == l1.info['id']

    # /v1/invoice with a correct rune but missing parameters
    rune_invoice = l1.rpc.createrune(restrictions=[["method=invoice"]])['rune']
    response = http_session.post(base_url + '/v1/invoice', headers={'Rune': rune_invoice},
                                 verify=ca_cert)
    assert response.status_code == 500
    assert response.json()['code'] == -32602

    # /v1/invoice with a correct rune but wrong parameters
    rune_invoice = l1.rpc.createrune(restrictions=[["method=invoice"]])['rune']
    response = http_session.post(base_url + '/v1/invoice', headers={'Rune': rune_invoice},
                                 data={'amount_msat': '<WRONG>',
                                       'label': 'label',
                                       'description': 'description'},
                                 verify=ca_cert)
    assert response.status_code == 500
    assert response.json()['code'] == -32602

    # l2 pays l1's invoice where the invoice is created with /v1/invoice
    rune_invoice = l1.rpc.createrune(restrictions=[["method=invoice"]])['rune']
    response = http_session.post(base_url + '/v1/invoice', headers={'Rune': rune_invoice},
                                 data={'amount_msat': '50000000',
                                       'label': 'label',
                                       'description': 'description'},
                                 verify=ca_cert)
    assert response.status_code == 201
    assert 'bolt11' in response.json()


def test_large_response(node_factory):
    """Test a large reply still works (and msat fields are integers!)"""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    # Add 500 invoices, test list
    NUM_INVOICES = 500
    for i in range(NUM_INVOICES):
        l1.rpc.invoice(amount_msat=100, label=str(i), description="inv")

    rune = l1.rpc.createrune()['rune']
    response = http_session.post(base_url + '/v1/listinvoices', headers={'Rune': rune},
                                 verify=ca_cert)
    # No, this doesn't return JSON, it *parses* it into a Python object!
    resp = response.json()

    # Make sure it hasn't turned msat fields into strings!
    assert not isinstance(resp['invoices'][0]['amount_msat'], Millisatoshi)
    assert len(resp['invoices']) == NUM_INVOICES


# Tests for websocket are written separately to avoid flake8
# to complain with the errors F811 like this "F811 redefinition of
# unused 'message'".

def notifications_received_via_websocket(l1, base_url, http_session, rpc_method='invoice', rpc_params=[100000, 'label', 'description'], expect_error=None, expect_notification='invoice_creation'):
    """Return the list of notifications received by the websocket client.

    We try to connect to the websocket server running at `base_url`
    with `http_session` parameters.  Then we create an invoice on the node:

    - if we were effectively connected, we received an `invoice_creation`
      notification via websocket that should be in the list of notifications
      we return.
    - if we couldn't connect to the websocket server, the notification list
      we return is empty."""
    http_session.headers.update({"upgrade": "websocket"})
    notifications = []
    connection_error_msg = None

    def connect():
        sio = socketio.Client(http_session=http_session, reconnection=False)

        @sio.event
        def message(data):
            notifications.append(data)

        @sio.event
        def connect_error(data):
            nonlocal connection_error_msg
            connection_error_msg = str(data)

        sio.connect(base_url, wait_timeout=10)
        return sio

    sio = None
    for attempt in range(3):
        try:
            sio = connect()
            break
        except socketio.exceptions.ConnectionError:
            if expect_error:
                # If the CONNECT_ERROR packet arrived, check the text the
                # server sent.  Otherwise it may have arrived after the
                # client's connect timeout, so confirm the rejection from
                # the node log instead.
                if connection_error_msg is None:
                    l1.daemon.wait_for_log(rf'verify_rune failed: .*{re.escape(expect_error)}')
                elif expect_error not in connection_error_msg:
                    raise ValueError(f"Expected error code `{expect_error}`, got `{connection_error_msg}` instead")
                return notifications
            # The namespace CONNECT reply is not always received before the
            # client's connect timeout; give it another go.
            if attempt == 2:
                raise
            time.sleep(1)
    assert sio is not None
    if expect_error:
        raise Exception(f"did not raise expected error {expect_error}")
    # trigger notification by calling method
    rpc_call = getattr(l1.rpc, rpc_method)
    rpc_call(*rpc_params)
    wait_for(lambda: any(isinstance(n, dict) and expect_notification in n for n in notifications))
    sio.disconnect()
    return notifications


def test_websocket_no_rune(node_factory):
    """Test websocket with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # http session
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    # no rune provided => no websocket connection and no notification received
    notifications = notifications_received_via_websocket(l1, base_url, http_session, expect_error="Missing rune")
    assert len(notifications) == 0


def test_websocket_wrong_rune(node_factory):
    """Test websocket with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # http session
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    # wrong rune provided => no websocket connection and no notification received
    http_session.headers.update({"rune": "jMHrjVJb5l9-mjEd7zwux7Ookra1fgZ8wa9D8QbVT-w9MA=="})

    notifications = notifications_received_via_websocket(l1, base_url, http_session, expect_error="Not derived from master")
    l1.daemon.logsearch_start = 0
    assert l1.daemon.wait_for_log(r"Error code 1501: Not authorized: Not derived from master")
    assert len(notifications) == 0


def test_websocket_unrestricted_rune(node_factory):
    """Test websocket with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # http session
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    # unrestricted rune provided => websocket connection and notifications received
    rune_unrestricted = l1.rpc.createrune()['rune']
    http_session.headers.update({"rune": rune_unrestricted})
    notifications = notifications_received_via_websocket(l1, base_url, http_session)
    assert len([n for n in notifications if not n.get('invoice_creation') is None]) == 1


def test_websocket_rune_readonly(node_factory):
    """Test websocket with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # http session
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    # readonly rune provided => no websocket connection and no notification received
    rune_readonly = l1.rpc.createrune(restrictions="readonly")['rune']
    http_session.headers.update({"rune": rune_readonly})
    notifications = notifications_received_via_websocket(l1, base_url, http_session, expect_error="Not permitted: method does not start with list AND method does not start with get AND method is not equal to summary")
    assert len(notifications) == 0


def test_websocket_rune_notifications(node_factory):
    """Test websocket with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # http session
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    # rune authorizing clnrest-notifications method provided => websocket connection and notifications received
    rune_clnrest_notifications = l1.rpc.createrune(restrictions=[["method=clnrest-notifications"]])['rune']
    http_session.headers.update({"rune": rune_clnrest_notifications})
    notifications = notifications_received_via_websocket(l1, base_url, http_session)
    assert len([n for n in notifications if not n.get('invoice_creation') is None]) == 1


def test_websocket_rune_no_notifications(node_factory):
    """Test websocket with default values for options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)

    # http session
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    # with a rune which doesn't authorized clnrest-notifications method => no websocket connection and no notification received
    rune_no_clnrest_notifications = l1.rpc.createrune(restrictions=[["method/clnrest-notifications"]])['rune']
    http_session.headers.update({"rune": rune_no_clnrest_notifications})
    notifications = notifications_received_via_websocket(l1, base_url, http_session, expect_error="Not permitted: method is equal to clnrest-notifications")
    assert len([n for n in notifications if n.find('invoice_creation') > 0]) == 0


def test_numeric_msat_notification(node_factory):
    """Test that msat fields are integers in notifications also."""
    # start a node with clnrest
    rest_port = str(node_factory.get_unused_port())
    base_url = 'http://127.0.0.1:' + rest_port
    l1, l2 = node_factory.get_nodes(2, opts=[{}, {'clnrest-port': rest_port, 'clnrest-protocol': 'http'}])
    node_factory.join_nodes([l1, l2], wait_for_announce=True)
    http_session = http_session_with_retry()

    # create an invoice on l2
    inv = l2.rpc.invoice(5000000, 'test_invoice_payment_notification', 'test_invoice_payment_notification_description')

    # create rune authorizing clnrest-notifications method
    rune_clnrest_notifications = l2.rpc.createrune(restrictions=[["method=clnrest-notifications"]])['rune']
    http_session.headers.update({"rune": rune_clnrest_notifications})
    notifications = notifications_received_via_websocket(
        l1, base_url, http_session, 'xpay', [inv['bolt11']],
        expect_notification='invoice_payment',
    )
    filtered_notifications = [n for n in notifications if 'invoice_payment' in n]

    assert isinstance(filtered_notifications[0]['invoice_payment']['msat'], int)
    assert filtered_notifications[0]['invoice_payment']['msat'] == 5000000


def test_options(node_factory):
    """Test startup options `clnrest-host`, `clnrest-protocol` and `clnrest-certs`."""
    # with invalid port
    rest_port = 1000
    l1 = node_factory.get_node(options={'clnrest-port': rest_port})
    assert l1.daemon.is_in_log(f'plugin-clnrest: Killing plugin: disabled itself at init: `clnrest-port` {rest_port}, should be a valid available port between 1024 and 65535.')

    # with invalid protocol
    rest_port = str(node_factory.get_unused_port())
    rest_protocol = 'htttps'
    l1 = node_factory.get_node(options={'clnrest-port': rest_port,
                                        'clnrest-protocol': rest_protocol})
    assert l1.daemon.is_in_log(r'plugin-clnrest: Killing plugin: disabled itself at init: `clnrest-protocol` can either be http or https.')

    # with invalid host
    rest_port = str(node_factory.get_unused_port())
    rest_host = '127.0.0.12.15'
    l1 = node_factory.get_node(options={'clnrest-port': rest_port,
                                        'clnrest-host': rest_host})
    assert l1.daemon.is_in_log(r'plugin-clnrest: Killing plugin: disabled itself at init: `clnrest-host` should be a valid IP.')


def test_custom_certs_no_retry_wait(node_factory):
    """Custom --clnrest-certs skips waiting for cln-grpc certificate generation."""
    rest_port = str(node_factory.get_unused_port())
    rest_certs = node_factory.directory + '/custom-clnrest-certs'
    l1 = node_factory.get_node(options={
        'clnrest-port': rest_port,
        'clnrest-certs': rest_certs,
    })
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log(f'plugin-clnrest: REST server running at https://127.0.0.1:{rest_port}')
    assert (Path(rest_certs) / 'ca.pem').exists()
    assert not l1.daemon.is_in_log('Certificates incomplete. Retrying')

    # A relative path resolving to the default lightning directory must still
    # wait for cln-grpc rather than racing it.
    rest_port2 = str(node_factory.get_unused_port())
    l2 = node_factory.get_node(options={
        'disable-plugin': 'cln-grpc',
        'clnrest-port': rest_port2,
        'clnrest-certs': '.',
    })
    l2.daemon.logsearch_start = 0
    l2.daemon.wait_for_log('Certificates incomplete. Retrying')


def test_http_headers(node_factory):
    """Test HTTP headers set with `clnrest-csp` and `clnrest-cors-origins` options."""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    # Default values for `clnrest-csp` and `clnrest-cors-origins` options
    response = http_session.get(base_url + '/v1/list-methods', verify=ca_cert)
    assert response.headers['Content-Security-Policy'] == "default-src 'self'; font-src 'self'; img-src 'self' data:; frame-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline';"
    assert response.headers['Access-Control-Allow-Origin'] == '*'
    # This might happen really early!
    l1.daemon.logsearch_start = 0
    l1.daemon.wait_for_log(f'plugin-clnrest: REST server running at {base_url}')

    # Custom values for `clnrest-csp` and `clnrest-cors-origins` options
    rest_port = str(node_factory.get_unused_port())
    rest_certs = node_factory.directory + '/clnrest-certs'
    l2 = node_factory.get_node(options={
        'clnrest-port': rest_port,
        'clnrest-certs': rest_certs,
        'clnrest-csp': "default-src 'self'; font-src 'self'; img-src 'self'; frame-src 'self'; style-src 'self'; script-src 'self';",
        'clnrest-cors-origins': ['https://localhost:5500', 'http://192.168.1.30:3030', 'http://192.168.1.10:1010']
    })
    base_url = 'https://127.0.0.1:' + rest_port
    # This might happen really early!
    l2.daemon.logsearch_start = 0
    l2.daemon.wait_for_log(f'plugin-clnrest: REST server running at {base_url}')
    ca_cert = Path(rest_certs) / 'ca.pem'

    response = http_session.get(base_url + '/v1/list-methods',
                                headers={'Origin': 'http://192.168.1.30:3030'},
                                verify=ca_cert)
    assert response.headers['Content-Security-Policy'] == "default-src 'self'; font-src 'self'; img-src 'self'; frame-src 'self'; style-src 'self'; script-src 'self';"
    assert response.headers['Access-Control-Allow-Origin'] == 'http://192.168.1.30:3030'
    response = http_session.get(base_url + '/v1/list-methods',
                                headers={'Origin': 'http://192.168.1.10:1010'},
                                verify=ca_cert)
    assert response.headers['Access-Control-Allow-Origin'] == 'http://192.168.1.10:1010'


def test_websocket_upgrade_header(node_factory):
    """Test that not setting an upgrade header leads to rejection"""
    # start a node with clnrest
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()
    http_session.verify = ca_cert.as_posix()

    sio = socketio.Client(http_session=http_session, reconnection=False)
    notifications = []
    connection_error_msg = None

    @sio.event
    def message(data):
        notifications.append(data)

    @sio.event
    def connect_error(data):
        nonlocal connection_error_msg
        connection_error_msg = str(data)

    try:
        sio.connect(base_url)
    except socketio.exceptions.ConnectionError:
        # If the CONNECT_ERROR packet arrived, check the text the server sent;
        # otherwise it may have arrived after the client's connect timeout, so
        # confirm the rejection from the node log instead.
        if connection_error_msg is None:
            l1.daemon.wait_for_log(r'verify_rune failed: .*Missing rune')
        elif 'Missing rune' not in connection_error_msg:
            raise ValueError(f"Expected error code `Missing rune`, got `{connection_error_msg}` instead")
    else:
        sio.disconnect()
        raise Exception("did not raise expected error Missing rune")

    assert not sio.connected
    # trigger notification by calling method
    l1.rpc.invoice(100000, 'label', 'description')
    sio.disconnect()

    assert len(notifications) == 0


def test_accept_header_types(node_factory):
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    rune = l1.rpc.createrune(restrictions=[])['rune']

    response = http_session.post(base_url + '/v1/getinfo',
                                 headers={'Rune': rune},
                                 verify=ca_cert)
    response.raise_for_status()
    assert response.json()['id'] == l1.info['id']

    response = http_session.post(base_url + '/v1/getinfo',
                                 headers={'Rune': rune, 'Accept': 'application/json'},
                                 verify=ca_cert)
    response.raise_for_status()
    assert response.json()['id'] == l1.info['id']

    response = http_session.post(base_url + '/v1/getinfo',
                                 headers={'Rune': rune, 'Accept': 'application/yaml'},
                                 verify=ca_cert)
    response.raise_for_status()
    assert f"id: {l1.info['id']}" in response.text

    response = http_session.post(base_url + '/v1/getinfo',
                                 headers={'Rune': rune, 'Accept': 'application/xml'},
                                 verify=ca_cert)
    response.raise_for_status()
    assert f"<id>{l1.info['id']}</id>" in response.text

    response = http_session.post(base_url + '/v1/getinfo',
                                 headers={'Rune': rune, 'Accept': 'application/x-www-form-urlencoded'},
                                 verify=ca_cert)
    response.raise_for_status()
    assert f"id={l1.info['id']}" in response.text


def test_content_type_header_types(node_factory):
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    datastore_res = l1.rpc.datastore(key=['project'], string='core lightning', mode='must-create')
    rune = l1.rpc.createrune(restrictions=[])['rune']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune},
                                          data=json.dumps({'key': ['project']}),
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']
    assert datastore_key[0]['string'] == datastore_res['string']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/json'},
                                          data=json.dumps({'key': ['project']}),
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']
    assert datastore_key[0]['string'] == datastore_res['string']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/yaml'},
                                          data=f"key: {datastore_res['key']}",
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']
    assert datastore_key[0]['string'] == datastore_res['string']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/xml'},
                                          data=f"<listdatastore><key>{datastore_res['key'][0]}</key></listdatastore>",
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']
    assert datastore_key[0]['string'] == datastore_res['string']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/x-www-form-urlencoded'},
                                          data={'key': datastore_res['key']},
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']
    assert datastore_key[0]['string'] == datastore_res['string']


def test_matching_accept_and_content_types(node_factory):
    l1, base_url, ca_cert = start_node_with_clnrest(node_factory)
    http_session = http_session_with_retry()

    datastore_res = l1.rpc.datastore(key=['project'], string='core lightning', mode='must-create')

    rune = l1.rpc.createrune(restrictions=[])['rune']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune},
                                          data=json.dumps({'key': datastore_res['key']}),
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/json', 'Accept': 'application/json'},
                                          data=json.dumps({'key': datastore_res['key']}),
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    datastore_key = listdatastore_res.json()["datastore"]
    assert len(datastore_key) == 1
    assert datastore_key[0]['key'] == datastore_res['key']

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/yaml', 'Accept': 'application/yaml'},
                                          data=f"key: {datastore_res['key']}",
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    assert f"key:\n  - {datastore_res['key'][0]}" in listdatastore_res.text

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/xml', 'Accept': 'application/xml'},
                                          data=f"<listdatastore><key>{datastore_res['key'][0]}</key></listdatastore>",
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    assert f"<key>{datastore_res['key'][0]}</key>" in listdatastore_res.text

    listdatastore_res = http_session.post(base_url + '/v1/listdatastore',
                                          headers={'Rune': rune, 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/x-www-form-urlencoded'},
                                          data={'key': datastore_res['key']},
                                          verify=ca_cert)
    listdatastore_res.raise_for_status()
    assert f"datastore[0][key][0]={datastore_res['key'][0]}" in listdatastore_res.text


def test_dynamic_path_matching(node_factory):
    l1, base_url, ca_cert = start_node_with_clnrest(
        node_factory, os.path.join(os.getcwd(), "tests/plugins/dynamic_clnrest_path.py")
    )
    http_session = http_session_with_retry()

    rune = l1.rpc.createrune(restrictions=[])["rune"]

    dynamic_res = http_session.get(base_url + "/test/dynamic/clnrest", headers={"Rune": rune}, verify=ca_cert)
    assert dynamic_res.status_code == 405
    assert dynamic_res.json()["code"] == -32601
    assert dynamic_res.json()["message"] == "Dynamic path: test/dynamic/clnrest has no http_method:GET registered"

    dynamic_res = http_session.post(
        base_url + "/test/dynamic/clnrest", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-dynamic-clnrest"] == "success"

    dynamic_res = http_session.patch(
        base_url + "/test/dynamic/clnrest", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-dynamic-clnrest-2"] == "success-2"

    dynamic_res = http_session.delete(
        base_url + "/test/dynamic/clnrest", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-dynamic-clnrest"] == "success"

    dynamic_res = http_session.get(
        base_url + "/v2/ct1/go", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["capture"] == "ct1"
    assert dynamic_json["version"] == "2"


def test_dynamic_path_conflicts(node_factory):
    l1, base_url, ca_cert = start_node_with_clnrest(
        node_factory, os.path.join(os.getcwd(), "tests/plugins/dynamic_clnrest_path.py")
    )

    with pytest.raises(
        RpcError, match="already exists with http_method: GET"
    ):
        l1.rpc.call(
            "clnrest-register-path",
            {
                "path": r"v{version}/{capture}/go",
                "rpc_method": "capture-route",
                "rune_restrictions": {"params": {"amount_msat": 9999}},
                "http_method": "GET",
            },
        )

    with pytest.raises(
        RpcError, match="already exists with http_method: GET"
    ):
        l1.rpc.call(
            "clnrest-register-path",
            {
                "path": r"v1/{capture}/go",
                "rpc_method": "capture-route",
                "rune_restrictions": {"params": {"amount_msat": 9999}},
                "http_method": "GET",
            },
        )

    l1.rpc.call(
        "clnrest-register-path",
        {
            "path": r"v1/{capture}/go",
            "rpc_method": "capture-route",
            "rune_restrictions": {"params": {"amount_msat": 9999}},
        },
    )

    l1.rpc.call(
        "clnrest-register-path",
        {
            "path": r"v1/keys/{keyset_id}",
            "rpc_method": "normal-route",
        },
    )

    l1.rpc.call(
        "clnrest-register-path",
        {
            "path": r"v1/keys",
            "rpc_method": "normal-route",
        },
    )

    with pytest.raises(RpcError, match="Path must not be root"):
        l1.rpc.call(
            "clnrest-register-path",
            [r"/", "normal-route"],
        )

    with pytest.raises(RpcError, match="Path must not be empty"):
        l1.rpc.call(
            "clnrest-register-path",
            {
                "path": r"",
                "rpc_method": "normal-route",
            },
        )

    with pytest.raises(RpcError, match="Wildcards not supported"):
        l1.rpc.call(
            "clnrest-register-path",
            {
                "path": r"/{*wild}",
                "rpc_method": "normal-route",
            },
        )


def test_dynamic_path_rune(node_factory):
    l1, base_url, ca_cert = start_node_with_clnrest(
        node_factory, os.path.join(os.getcwd(), "tests/plugins/dynamic_clnrest_path.py")
    )

    with pytest.raises(RpcError, match="rune_required must be true for anything but GET requests"):
        l1.rpc.call(
            "clnrest-register-path",
            {
                "path": r"v1/keys/{keyset_id}",
                "rpc_method": "normal-route",
                "http_method": "PATCH",
                "rune_required": False,
            },
        )

    http_session = http_session_with_retry()

    dynamic_res = http_session.post(base_url + "/test/no/rune_restrictions", verify=ca_cert)
    assert dynamic_res.status_code == 403
    assert dynamic_res.json()["code"] == 1501
    assert dynamic_res.json()["message"] == "Not authorized: Missing rune"

    rune = l1.rpc.createrune()["rune"]
    dynamic_res = http_session.post(
        base_url + "/test/no/rune_restrictions", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-dynamic-clnrest"] == "success"

    dynamic_res = http_session.get(base_url + "/test/no/rune_required", verify=ca_cert)
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-dynamic-clnrest"] == "success"

    rune = l1.rpc.createrune(
        restrictions=[
            ["id=0266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c03518"]
        ]
    )["rune"]

    dynamic_res = http_session.post(
        base_url + "/invalid/nodeid", headers={"Rune": rune}, verify=ca_cert
    )
    assert dynamic_res.status_code == 401
    assert dynamic_res.json()["code"] == 1502
    assert (
        dynamic_res.json()["message"]
        == "Not permitted: id is not equal to 0266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c03518"
    )

    rune = l1.rpc.createrune(
        restrictions=[
            ["id=035d2b1192dfba134e10e540875d366ebc8bc353d5aa766b80c090b39c3a5d885d"]
        ]
    )["rune"]

    dynamic_res = http_session.post(
        base_url + "/invalid/nodeid", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-invalid-nodeid"] == "success"

    rune = l1.rpc.createrune(restrictions=[["method=notpay"]])["rune"]
    dynamic_res = http_session.post(
        base_url + "/test/dynamic/clnrest", headers={"Rune": rune}, verify=ca_cert
    )
    assert dynamic_res.status_code == 401
    assert dynamic_res.json()["code"] == 1502
    assert (
        dynamic_res.json()["message"] == "Not permitted: method is not equal to notpay"
    )

    rune = l1.rpc.createrune(restrictions=[["method=xpay"]])["rune"]
    dynamic_res = http_session.post(
        base_url + "/test/dynamic/clnrest", headers={"Rune": rune}, verify=ca_cert
    )
    dynamic_res.raise_for_status()
    dynamic_json = dynamic_res.json()
    assert dynamic_json["test-dynamic-clnrest"] == "success"


def test_large_request_body(node_factory):
    """Test large request bodies getting rejected without a crash.

    Run over plain HTTP: with TLS, a client that sends the whole body before
    reading the response can only see a connection reset instead of the 413,
    depending on the OpenSSL version.
    """
    l1, base_url, _ = start_node_with_clnrest(node_factory, protocol='http')
    http_session = http_session_with_retry()

    body = b'{"pad":"' + b"B" * (32 * 1024 * 1024) + b'"}'
    response = http_session.post(base_url + "/v1/getinfo", data=body)
    assert response.status_code == 413
    assert response.json()["code"] == -32600
    assert "Request body exceeds the maximum allowed size" in response.json()["message"]

    l1.rpc.getinfo()

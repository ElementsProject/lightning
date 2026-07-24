# NOTE: For detailed documentation, refer to https://docs.corelightning.org/docs/writing-json-schemas.
# NOTE: Set the test `TIMEOUT` to greater than 3 seconds to prevent failures caused by waiting on the bitcoind response.
# The `dev-bitcoind-poll` interval is 3 seconds, so a shorter timeout may result in test failures.
# NOTE: Different nodes are selected to record examples based on data availability, quality, and volume.
# For example, node `l1` is used to capture examples for `listsendpays`, whereas node `l2` is utilized for `listforwards`.


from fixtures import *  # noqa: F401,F403
from fixtures import TEST_NETWORK, ALL_RESOURCES
from pyln.client import RpcError, Millisatoshi  # type: ignore
from pyln.testing.utils import GENERATE_EXAMPLES
from typing import Any, Mapping, Dict, List
from dataclasses import dataclass
from utils import only_one, mine_funding_to_announce, sync_blockheight, wait_for, first_scid, serialize_payload_tlv, serialize_payload_final_tlv
import socket
import sys
import os
import time
import pytest
import unittest
import json
import logging
import ast
import subprocess
from collections import defaultdict

CWD = os.getcwd()
BASE_PORTNUM = int(os.environ.get('BASE_PORTNUM', 30000))
CLN_NEXT_VERSION = os.environ.get('CLN_NEXT_VERSION', 'v' + open(os.path.join('.version'), 'r').read().strip())
FUND_WALLET_AMOUNT_SAT = 200000000
FUND_CHANNEL_AMOUNT_SAT = 10**6
REGENERATING_RPCS = []
ALL_RPC_EXAMPLES = {}
EXAMPLES_JSON = {}
LOG_FILE = './tests/autogenerate-examples-status.log'
IGNORE_RPCS_LIST = ['dev-splice', 'reckless', 'sql-template']
EXPECTED_WALLET_TXIDS = defaultdict(set)


if os.path.exists(LOG_FILE):
    open(LOG_FILE, 'w').close()
logger = logging.getLogger(__name__)


class MissingExampleError(Exception):
    pass


def check_ports(portrange):
    for port in portrange:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                logger.error(f'Port {port} in use!')
                raise


def wait_for_htlcs_settled(nodes, timeout=10):
    """Block until no node has any HTLC still in a non-terminal state.

    This serializes example generation against the async HTLC/forward
    settlement pipeline, so that examples reading off listhtlcs,
    listchannelmoves, and the bkpr-* ledgers see a stable, fully-settled
    view rather than racing the payment(s) that were just fired off.
    """
    active_states = {'SENT_ADD_HTLC', 'RCVD_ADD_HTLC', 'SENT_ADD_COMMIT',
                     'RCVD_ADD_COMMIT', 'SENT_ADD_REVOCATION', 'RCVD_ADD_REVOCATION'}

    def _settled():
        for n in nodes:
            for chan in n.rpc.listpeerchannels()['channels']:
                for htlc in chan.get('htlcs', []):
                    if htlc.get('state') in active_states:
                        return False
        return True
    wait_for(_settled, timeout=timeout)


def pinned_utxos(node, key=None):
    """Return this node's current UTXOs as 'txid:vout' strings, sorted by a
    deterministic key, so RPCs that would otherwise auto-select coins
    (fundpsbt, multiwithdraw, withdraw) don't race wallet-internal ordering.
    """
    if key is None:
        def key(o):
            return (o['txid'], o['output'])
    outputs = sorted(node.rpc.listfunds()['outputs'], key=key)
    return [f"{o['txid']}:{o['output']}" for o in outputs]


def register_wallet_tx(node, txid):
    """Record a txid this node's wallet should eventually track, so we can
    wait for it to actually land before reading listtransactions() later.
    Call this immediately after any RPC that spends from or funds a node's
    wallet (fundchannel, close, withdraw, multiwithdraw, sendpsbt, splice).
    """
    if txid:
        EXPECTED_WALLET_TXIDS[node].add(txid)


def wait_for_wallet_txs(node, timeout=10):
    """Block until every txid registered for this node via
    register_wallet_tx() actually appears in its listtransactions() output.
    Wallet-tracked tx history updates asynchronously via a db hook, so a
    transaction from long ago in the script may still not be recorded --
    'stable across two reads' is not a safe proxy for 'landed', since it
    can also be stably *absent* if polled before the write ever fires.
    """
    expected = EXPECTED_WALLET_TXIDS[node]
    if not expected:
        return
    wait_for(lambda: expected <= {t['hash'] for t in node.rpc.listtransactions()['transactions']},
             timeout=timeout)


@dataclass(frozen=True)
class Rewriter:
    section: str                     # e.g. "connect"
    example_id: str                  # e.g. "example:connect#1"
    requests: List[Mapping[str, Any]]
    responses: List[Mapping[str, Any]]


def _merge_list(dst: List[Any], patch: List[Any]) -> None:
    """Element-wise list merge.  Lengths must be the same"""
    assert len(patch) == len(dst)
    for i, pv in enumerate(patch):
        dv = dst[i]
        if isinstance(pv, Mapping) and isinstance(dv, dict):
            _deep_update(dv, pv)
        else:
            dst[i] = pv


def _deep_update(dst: Dict[str, Any], patch: Mapping[str, Any]) -> None:
    """Deep merge into dst, modifying it in place."""
    for k, v in patch.items():
        if isinstance(v, Mapping) and isinstance(dst.get(k), dict):
            _deep_update(dst[k], v)
        elif isinstance(v, list) and isinstance(dst.get(k), list):
            _merge_list(dst[k], v)
        else:
            dst[k] = v


def rewrite_example(all_examples: Dict[str, Any], rw: Rewriter) -> None:
    """Modify the examples dict in place for the specified example."""
    section = all_examples.get(rw.section)
    if not section or "examples" not in section:
        raise KeyError(f"Section {rw.section!r} not found")

    for ex in section["examples"]:
        req = ex.get("request", {})
        resp = ex.get("response", {})

        if req.get("id") == rw.example_id:
            for resp_patch in rw.responses:
                _deep_update(resp, resp_patch)
            for req_patch in rw.requests:
                _deep_update(req.setdefault("params", {}), req_patch)
            return

    raise ValueError(f"Example with id {rw.example_id!r} not found in section {rw.section!r}")


def fixup_listconfigs(configvars: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    # Boutique: getinfo plugin paths will contain build directory: change them to /usr/local/libexec/plugins/
    for cv in configvars.values():
        if 'plugin' in cv:
            cv['plugin'] = "/usr/local/libexec/plugins/" + cv['plugin'].split('/')[-1]
    # And they are in plugin-response order, so sort:
    return dict(sorted(configvars.items(),
                       key=lambda kv: (1, kv[1]["plugin"], kv[0]) if "plugin" in kv[1] else (0, "", "")))


def fixup_plugin(examples: List[Dict[str, Any]]):
    # Boutique: plugin paths contain the build directory: change them to /usr/local/libexec/plugins/
    def canonical(path: str) -> str:
        return "/usr/local/libexec/plugins/" + path.split('/')[-1]

    for ex in examples:
        params = ex['request'].get('params')
        if isinstance(params, dict) and 'plugin' in params:
            params['plugin'] = canonical(params['plugin'])
        for p in ex['response'].get('plugins', []):
            p['name'] = canonical(p['name'])


def fixup_listnetworkevents(examples: List[Dict[str, Any]]) -> None:
    """Replace per-run values in listnetworkevents examples with fixed ones."""
    fixed_duration = {'connect': 1000000, 'ping': 400000, 'disconnect': 10000000}
    for ex in examples:
        for ev in ex['response'].get('networkevents', []):
            if 'duration_nsec' in ev:
                ev['duration_nsec'] = fixed_duration.get(ev['type'], 1000000)
            if ev.get('reason', '').startswith('connect command'):
                ev['reason'] = f'connect command "pytest:connect#{ev["created_index"]}"'


def rewrite_examples(examples: Dict[str, Any]):
    """Despite being deterministic, some thing still need fixing up"""

    canned_scbs = ["0000000000000006f4e1de801de57374d5737da622611e3a1ad9f16d5df9c30fceecc11ce732eeeb022d223620a359a47ff7f7ac447c85c46c923da53389221a0054c11c1e3ca31d59017f000001a95cbe3270e5e0998af5eb0a67f7bf6e8d5b3d3d43059b3e4cfbd1e4fca6152c51320000000100000000000f42400003401000000000eb015c0000fffffffffffe000000020000ffffffffffff3283fc1863a9702a8e188ed55475324e55485a8758d2068cfea35851418c55740000fffffffffffed00ec892b1739b55ddc0cca2988d8731eb33f2295c1fcc13fdbdfff9d3f85d6d038402a6939f0f9d5c7a41464169eb692b4d2d73266b3c46345cd036ca577a15bdeeaa027662682a646ce7671c3a091bf639176e87d3379022126b209ebadadae19ffc0e02c59668c64362eaeabf44ee4f10b98fc92412cbea74b6f3a917423dfdf3ca282602773e6c29472ab708e5b127e8ae1ce2d8b7f56b457299f93bb72bb73fdbcf91770501010702a5f8",
                   "000000000000000121bd30cac60f477f2c4267220b1702a6ec5780db34f9934fa94b8c0508bf3357035d2b1192dfba134e10e540875d366ebc8bc353d5aa766b80c090b39c3a5d885d017f000001dcf8fdd5381f36008c3eac24cdde5ec0fea8f39240575ef0cb4406cb51ad419dd7810000000000000000000f424000034010000000011301840000fffffffffffa000000030000fffffffffffb8ff7d0df4eee78e558b4e07f82049aaa933f4f4932e13e1e7fee5cb103f7a0b50000fffffffffffa79176754ea338ffa080591b946a6ac1c47ff579ae7e45857bf01261ebe1c46ba0000fffffffffffcbdb924885293efdaa1ba8f556161f4fe525c19483def49b9af85c1623bc6d27b038402add69f29ad433cb7d4c9470f2d49d80245fd9e76a992197528a131e37711efac02c57de22185162001ffaf2e61b053b1d0e280d73ecec1b04916df2c65642d94a102cd4e1a07ee85714b6eada09d9cf81aeb15bfc72ddd003235530c58bbd0c0144902b10f36d2ebab3ce560abf15ceb1bef619491e0597a794fdafcfdf8708eec9e2d0501010702a5f8",
                   "00000000000000027512083907c74ed3a045e9bf772b3d72948eb93daf84a1cee57108800451aaf2035d2b1192dfba134e10e540875d366ebc8bc353d5aa766b80c090b39c3a5d885d017f000001dcf80239a9c9f2a91e69ba01800baf71f55efe457677b2e5cbd640b888dc1c9375b40000000000000000000f42400003401000000000c301340000ffffffffffff000000010000ffffffffffff0e07b6188dd51f15bb5cb9027950bf487a612dca57e2928de3f28f6ee796978b03840330b7ddf07e5bc779ea468875371ea25b560491c5feaeeb5e229ded3820d1d69103620748b3796c4988dd0fc63b92ae011dc989f15c433a55ed38e24318a43b4c93021bfe48bb1aded55878b00a3f00c5c1bffa1010510d8ba1c6372012ac9c3205d20201604aa7056ab8926038a846014bdbe4874ceef7ce45141b8009b0e2f49e7ec70501010702a5f8",
                   "0000000000000003222d999f537e32e9458c5db17a63e012dcced61340de06fda5bc30566270b0aa0266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c03518017f0000017531932479f6d82ee59c7aa67b99568de0a31c202f6a3ff18a6bdd1ec22683cf026500000000000000000bebb3cb00034010000000009b010c0001000000000000000000000384021f90b5f38e0c0ea50bccfcf70a32cd4395c8c544e70636b7cc41831fe33fb4ce03bcfb0d457dfa07f508f434e6a2f040dd3dd233e7002dbe1c1b5d86ed5d3efd76030a4ce755504748f47401fc016578a52e104cbbd28251f10b11e4b3e55d0fe1d303986bdd0842662b8d0d18147630a720e952a2cda624c63ef4903357d27e54f7920501000702a5f8",
                   "0000000000000004a4a379248e49d207cc984646e632e1a31105a85708b9d6d961a5018fdd489f5a0266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c03518017f000001970c7f07a15ce1fe1519d46536c4036f1c13527fa8bf52f6a5299b860f982ba2ed7e00000001000000000000753000034010000000009b010c000100000000000000000000038402c8aabcf1224df10e9d803dc3918797892fe0abec56d3e06f121bcebbe9ab0a2c03bd181375d57b8b1d15def9c5f9007b3c3ff98a140c0a44c9dc5f54ac7ea4baf30310952e08f9960711d8142dfa171c0fc2348762acea003f3897397f6ace8454130382da2a229450c4a8e8cea70bbd147eaaf981184bff8c1d70b70c30a494d848420501010702a5f8",
                   "000000000000000509eb55872cd9039ecd08281af756e23b15aad4129fd6a9bcd71b472114ebf43a0266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c03518017f000001970c64ed91a21c10208d715b59801b12b4a6eff9ea9e4e7d45971c298b62d90ece8e00000000000000000000c35000034010000000009b010c000100000000000000000000038402e885f38e784050b386fb32d20935acc61059d8b02b6bec0ac2bfc8b2c5cf7f3103ae69dbfc6511ba0781c13113e16e1557a875b910cb1cb1fe1ef95a7edb36135a03758d5faa8515942873911e21869b1b90a4be72af14b394bc064da6ba518b087003750b588cd1fb8d60276c12c1c3eef7e302e3772414234404289db8c10f5731320501010702a5f8"]

    canned_txs = ["02000000000101b8b4d0e0e51fdf02fa8ca958a3a44d2a2d38fcd405637d1ad8d00c118b0f08cb0100000000fdffffff0240420f00000000002200202bdf62cf77ca8d331ee03e40d1eb7fa14bb8078c3427d7714f271e37468645e866dad40b000000002251205f5ccf17471f681b995a3eadb89503818769d6be3f30c72584b60200a525ac3001409125e6c73c236127175f78daecea1dde07bd51f700a546b09cae1fe4c2ba0e7be798f1ba74d03bce5fb771ba6365b928743c3bd6a36a40ae0632c1d571569831a2000000",
                  "02000000000101fe42843e56bcbaa0b6c0180d60bf6d06a8b2e83ce8c6960fb7b3f68956a80a250100000000fdffffff01cbb3eb0b00000000220020c895be991f0db9ca781fca2b5d2b141e9320f1d559bc950df5c613a1f3f266490247304402201833d557338fbcf25bdb5c4be8e1b46a9ca1754fbfa52e31a54f67df725e99d0022048160e4384af6cd905759b2f4ef6836c4cf53edf4d1bb83df7e62ff04f0fa2b201210287eb973cfdd54b2e639261f95bf06a57318d1272961eccdb373853e33a591b72a2000000",
                  "020000000001078a2fd3ea26b70933064e0ce65c5fc96aa5b391cd4f3f77cf72a6025f384c44230200000000fdffffffde94f5eceb44e4009d4db17d86a2db3627b169ed4e1c372dbe2d6d1241f160680700000000fdffffff8a2fd3ea26b70933064e0ce65c5fc96aa5b391cd4f3f77cf72a6025f384c44230100000000fdffffffde94f5eceb44e4009d4db17d86a2db3627b169ed4e1c372dbe2d6d1241f160680600000000fdffffffde94f5eceb44e4009d4db17d86a2db3627b169ed4e1c372dbe2d6d1241f160680200000000fdffffff998ec03e55c570e7ec377381ccc25169330dc9d73063e12984d92a882157edfe0100000000fdffffff51c5c742b33aae881a536b973802a22466822a2fc68fbee79f2e73669d2972140000000000fdffffff02e8a1fa0b00000000160014c9096d43f408ea526020262ccdad7c8516b92a81a86100000000000022512036880784b15bfe1c53eb538108a248411759245c6610913c96dba41ea2a153fc02473044022022fddae81906617aecb331bd8b10bf5f071a20615bbb557b12dd5713d1b66dea02204a2fa399f2b4f8f31176ae72b61856674815c40095c65f6e91e6a0c8807dac3901210370eb10c2b3f30d1481ce0802a97c1345ca927cac5637831214f4b431436e57c501404d57e331e207b379ccd10aa9042d6fbd04d91a704ee4abf6c83b4cb8b0662b29701d7d39f8fb8bd1bae4a77b4403ef311d320a9dbb22b6d6b4a88add1dd44d030247304402203c99eb4e474ab2ea76cb3ebca70fc72e53c43bc105339a47fe85c64772c8df8202202ecaab4661a7150269ad90384f67a1eb7bfb81a20308b611633c34f7659ed985012102d89a2b5862744b39a15a6ab316b3e1aab0ebc1d63c610c17015ba1a9f8568fd40247304402206ed1e73c2eb02bc62fd007ba38885ab16f1c70ee12d148bee3ec82f0b77b6371022010c1394938da025e8b91af5578d9b15b3fd30d252d14a747080b26ad06be45af012103c93e0fee95a1c62556d78bab9591b8c3178ad669b94587710314293c70d7c6d8024730440220542f5306e35e361f58296d06e75e58ad12f1284dae0b818f1cdb3a779d049f5f02205a3201149afccc71e31af42fb9fc36b246d420b61a42269004f0bc23d34176580121028ebd2158aec94a0dcdba681f97dd634c5eacbde5b92721bf7724fe072e0199a80247304402205db7bd87654010e0b6ceecab7b3106db7a942dac5bf991717b959525f0a0d6ec022018190651b46317d17321bda5e0868accba3289b0d491fde9c1ea1c1e55ea364601210314f64072d89c7e1b0a3a339eb539d4878fbb065b89a26a2cf1dd55618de713ad014025ef526f9a442f151b07c6c9c8854c951f3bb6706beb50ae62da26d4c4aa6fbf7cc186a11d2aac0fb39366cbe4635cda06a6d1d5127b1e3e581b48b24722212a00000000"]

    canned_txids = ["eaa3e5f498b0d3de22f2e3b1dd5cad96952bdcb4da2cdac4f152ffad049ab062",
                    "bc2d63e50c4715cd46f2d1b0785aed3bca65666a81618a070efac4216b15238d",
                    "3dcebc39a0912b60b2b59892c7994ef0b05f0d05ce2194a2c423de6f74a9120b"]

    canned_psbts = ["cHNidP8BAP1zAQIAAAAHmY7APlXFcOfsN3OBzMJRaTMNydcwY+EphNkqiCFX7f4BAAAAAP3////elPXs60TkAJ1NsX2Gots2J7Fp7U4cNy2+LW0SQfFgaAIAAAAA/f///1HFx0KzOq6IGlNrlzgCoiRmgiovxo++558uc2adKXIUAAAAAAD9////ii/T6ia3CTMGTgzmXF/JaqWzkc1PP3fPcqYCXzhMRCMCAAAAAP3///+KL9PqJrcJMwZODOZcX8lqpbORzU8/d89ypgJfOExEIwEAAAAA/f///96U9ezrROQAnU2xfYai2zYnsWntThw3Lb4tbRJB8WBoBwAAAAD9////3pT17OtE5ACdTbF9hqLbNiexae1OHDctvi1tEkHxYGgGAAAAAP3///8CqGEAAAAAAAAiUSA2iAeEsVv+HFPrU4EIokhBF1kkXGYQkTyW26QeoqFT/Oih+gsAAAAAFgAUyQltQ/QI6lJgICYsza18hRa5KoEAAAAAAAEAiAIAAAABhSSP6eaHCYvgaZmYWCNd4LJmybru0g0xxBpi/orQrKkAAAAAFxYAFGCjCF4ZBkdMDYHidYX7XKkyDUZ0/f///wLNAekcAQAAABYAFLc4/LyfFqzeoTrzsC51yOSHadKXAMLrCwAAAAAWABQyxrjvGDyiWPMICWBUHgWZHV4jQm0AAAABAR8AwusLAAAAABYAFDLGuO8YPKJY8wgJYFQeBZkdXiNCIgIDFPZActicfhsKOjOetTnUh4+7BluJomos8d1VYY3nE61HMEQCIGOwf5U1PotTZDj4Bpr2gSefAaWHsULx2ftEepOn5t7ZAiBn4risxlDZijYKJOldED1DtuA7SxAqTLNmP715Vj75TAEiBgMU9kBy2Jx+Gwo6M561OdSHj7sGW4miaizx3VVhjecTrQgyxrjvAAAAAAABAP2jAQIAAAACii/T6ia3CTMGTgzmXF/JaqWzkc1PP3fPcqYCXzhMRCMAAAAAAP3///+KL9PqJrcJMwZODOZcX8lqpbORzU8/d89ypgJfOExEIwMAAAAA/f///wn6nh8MAAAAACJRINLQ8k2aPlluL7wIGeiJTIPFxYPrhi2QFWpeEpI5GU3V6AMAAAAAAAAiUSAJWN7r3IrgH0rywqGrBUI+Mgq6SYY9DkN2vUoc2UWgkegDAAAAAAAAFgAUwT35ign2KH3je+ALTalOZlE4QgDoAwAAAAAAABYAFCtypky/Hpgo4jezIFa/JmOKsnlC6AMAAAAAAAAWABShQDqn3mp6eeiZRfbZL5Epf3nXJOgDAAAAAAAAFgAUKV+UJX71FN7D7X1FScTuJjrhboToAwAAAAAAABYAFOTniVos32znefXGICyZ3j47Ozbo6AMAAAAAAAAiUSBto+278RAYnqDrfJXhjU6s4addGMVXgTtVdFu4Ys7LeqhhAAAAAAAAIlEgGCr3KLtji2QCcIsAMfSqJUTpSs3WPROB634gfWuo2ZiTAAAAAQEf6AMAAAAAAAAWABTBPfmKCfYofeN74AtNqU5mUThCACICAo69IViuyUoNzbpoH5fdY0xerL3luSchv3ck/gcuAZmoRzBEAiAtHGZEYCAPz8sFDkG7SA39qVhqjWPEWXAN06Es2wpjxwIgEqYLCz/j5RJpEIJ6Z7ttrhTeHzTaCN88DajDlIenTfsBIgYCjr0hWK7JSg3Numgfl91jTF6sveW5JyG/dyT+By4BmagIwT35igAAAAAAAQCJAgAAAAFMaoSGBm0uh490LK8y0ma2q8u9Gij/Ffpl4KvFR2P5MgEAAAAA/f///wIBLw8AAAAAACJRIBcTnZ/KtybH5s8Ffk5yQ77aO1Nyevd45N8FklU9axJ6QEIPAAAAAAAiACALnWQcigT56xGDZYnG+KG16PvQ+NSAMQedhLDkzwupa3MAAAABASsBLw8AAAAAACJRIBcTnZ/KtybH5s8Ffk5yQ77aO1Nyevd45N8FklU9axJ6ARNA1Ft+QWltOal7hGEcn3sxCT49KxCb3nm7Zs6hVjFy7pmxq93R0sOEDgEhffrvw11thnkDWwzkbTpbZdKLfdL55iEWcN50m+dEhiKRiZ2yn8o7mBketdhsPFVJWDGiGeSsvkIJANN1CAMAAAAAAAEA/WsBAgAAAAX8hZWMZ/xZH+pX1UKzsq98DWLeg84+d+lnLSZYTa9bEwEAAAAA/f////+BQym8PHp6TfDeTN2kNtTxKA53eDMgOONNdplRD2crAQAAAAD9////0rvxwZmzWkGfLxAar68dwKs9V8AUmiE17qFnZT1vyqEBAAAAAP3///+5XXRkjjH7bQwiAv8PhG0KzwhhC4Cpsk+oUk2u6tjUtwAAAAAA/f///9g4gxx9weRP9c1nUweKfcHQylWPXFJel2i3pSr97oLEAAAAAAD9////BFnvHwwAAAAAIlEgKrOtuIBRmlcyRylh4TkGlrgDSJGb/RmeLfL3Kx+FkEIFDQAAAAAAABYAFA1ppsDG0hunKR15qmvch8V+HL6brggAAAAAAAAWABScK0hX0t8TWYBn6KzXlQignVipnqhhAAAAAAAAIlEgbPHbppaaHevaBRdDa3cTBSboL2J0sL5Y15OlnZPCpvmCAAAAAQEfrggAAAAAAAAWABScK0hX0t8TWYBn6KzXlQignVipniICA3DrEMKz8w0Ugc4IAql8E0XKknysVjeDEhT0tDFDblfFRzBEAiBZPel9Z07o5XrMjvCoHmGtGJYfzLi9jjWeR9Yde+g5QAIgcBjQtFfakSh0rwol1TQd0USRVwSljfC4qqPPtqoFbpgBIgYDcOsQwrPzDRSBzggCqXwTRcqSfKxWN4MSFPS0MUNuV8UInCtIVwAAAAAAAQD9awECAAAABfyFlYxn/Fkf6lfVQrOyr3wNYt6Dzj536WctJlhNr1sTAQAAAAD9/////4FDKbw8enpN8N5M3aQ21PEoDnd4MyA44012mVEPZysBAAAAAP3////Su/HBmbNaQZ8vEBqvrx3Aqz1XwBSaITXuoWdlPW/KoQEAAAAA/f///7lddGSOMfttDCIC/w+EbQrPCGELgKmyT6hSTa7q2NS3AAAAAAD9////2DiDHH3B5E/1zWdTB4p9wdDKVY9cUl6XaLelKv3ugsQAAAAAAP3///8EWe8fDAAAAAAiUSAqs624gFGaVzJHKWHhOQaWuANIkZv9GZ4t8vcrH4WQQgUNAAAAAAAAFgAUDWmmwMbSG6cpHXmqa9yHxX4cvpuuCAAAAAAAABYAFJwrSFfS3xNZgGforNeVCKCdWKmeqGEAAAAAAAAiUSBs8dumlpod69oFF0NrdxMFJugvYnSwvljXk6Wdk8Km+YIAAAABAR8FDQAAAAAAABYAFA1ppsDG0hunKR15qmvch8V+HL6bIgIC2JorWGJ0SzmhWmqzFrPhqrDrwdY8YQwXAVuhqfhWj9RHMEQCICr1tMIp8JS/04pVv2SzFoTjjnzi24K4aWjMPHW6O3e3AiAjayLCUVeSpy3Swp14k5GKZusw4ACB0Q471MtjdNvemwEiBgLYmitYYnRLOaFaarMWs+GqsOvB1jxhDBcBW6Gp+FaP1AgNaabAAAAAAAABAP2jAQIAAAACii/T6ia3CTMGTgzmXF/JaqWzkc1PP3fPcqYCXzhMRCMAAAAAAP3///+KL9PqJrcJMwZODOZcX8lqpbORzU8/d89ypgJfOExEIwMAAAAA/f///wn6nh8MAAAAACJRINLQ8k2aPlluL7wIGeiJTIPFxYPrhi2QFWpeEpI5GU3V6AMAAAAAAAAiUSAJWN7r3IrgH0rywqGrBUI+Mgq6SYY9DkN2vUoc2UWgkegDAAAAAAAAFgAUwT35ign2KH3je+ALTalOZlE4QgDoAwAAAAAAABYAFCtypky/Hpgo4jezIFa/JmOKsnlC6AMAAAAAAAAWABShQDqn3mp6eeiZRfbZL5Epf3nXJOgDAAAAAAAAFgAUKV+UJX71FN7D7X1FScTuJjrhboToAwAAAAAAABYAFOTniVos32znefXGICyZ3j47Ozbo6AMAAAAAAAAiUSBto+278RAYnqDrfJXhjU6s4addGMVXgTtVdFu4Ys7LeqhhAAAAAAAAIlEgGCr3KLtji2QCcIsAMfSqJUTpSs3WPROB634gfWuo2ZiTAAAAAQEr6AMAAAAAAAAiUSBto+278RAYnqDrfJXhjU6s4addGMVXgTtVdFu4Ys7LegETQAEgNUF2llCAdY65fzDPFoegIh4zmpu7S6a4bVJaMjiIjg1sflk2T96Rau7mPqS7f4Z97TpMojuPvAmE8Frolr8hFrWBYzYNC2C6QrpVHtYFPjLo/7D7qyc9X9cW8UuOmSVCCQBslnTLAAAAAAABAP2jAQIAAAACii/T6ia3CTMGTgzmXF/JaqWzkc1PP3fPcqYCXzhMRCMAAAAAAP3///+KL9PqJrcJMwZODOZcX8lqpbORzU8/d89ypgJfOExEIwMAAAAA/f///wn6nh8MAAAAACJRINLQ8k2aPlluL7wIGeiJTIPFxYPrhi2QFWpeEpI5GU3V6AMAAAAAAAAiUSAJWN7r3IrgH0rywqGrBUI+Mgq6SYY9DkN2vUoc2UWgkegDAAAAAAAAFgAUwT35ign2KH3je+ALTalOZlE4QgDoAwAAAAAAABYAFCtypky/Hpgo4jezIFa/JmOKsnlC6AMAAAAAAAAWABShQDqn3mp6eeiZRfbZL5Epf3nXJOgDAAAAAAAAFgAUKV+UJX71FN7D7X1FScTuJjrhboToAwAAAAAAABYAFOTniVos32znefXGICyZ3j47Ozbo6AMAAAAAAAAiUSBto+278RAYnqDrfJXhjU6s4addGMVXgTtVdFu4Ys7LeqhhAAAAAAAAIlEgGCr3KLtji2QCcIsAMfSqJUTpSs3WPROB634gfWuo2ZiTAAAAAQEf6AMAAAAAAAAWABTk54laLN9s53n1xiAsmd4+Ozs26CICA8k+D+6VocYlVteLq5WRuMMXitZpuUWHcQMUKTxw18bYRzBEAiALg+JgYCsW7eNPSayO37G7t8x8LeZ0OKt0+bXk/WNZeQIgRNVl4lmOKCYtHRAMhY3DwgLXGogmlUtfsXqOlVlQr1IBIgYDyT4P7pWhxiVW14urlZG4wxeK1mm5RYdxAxQpPHDXxtgI5OeJWgAAAAAAIQf1sINiFW8CBgONa2VBOJw/VqHaxLvRKxxM6SSYxCdPaAkAqPFzMQ8AAAAAAA=="]

    rewrites = [
        # The command_id is highly caller dependent, so clean it up.
        Rewriter("askrene-listreservations",
                 "example:askrene-listreservations#1",
                 [],
                 [{"reservations": [{'command_id': 'examples.py:askrene-reserve#1/cln:askrene-reserve#2'},
                                    {'command_id': 'examples.py:askrene-reserve#2/cln:askrene-reserve#3'},
                                    {'command_id': 'examples.py:askrene-reserve#3/cln:askrene-reserve#4'},
                                    {'command_id': 'examples.py:askrene-reserve#4/cln:askrene-reserve#5'}]}]),
        # The proof changes each time
        Rewriter("fetchbip353",
                 "example:fetchbip353#1",
                 [],
                 [{"proof": "0473656e6404736f6d650475736572105f626974636f696e2d7061796d656e740673617473746f026d65000005000100000e10002c046d6174740475736572105f626974636f696e2d7061796d656e740b6d617474636f72616c6c6f03636f6d000473656e6404736f6d650475736572105f626974636f696e2d7061796d656e740673617473746f026d6500002e000100000e10005d00050d0600000e1068cbae9b68b92483d1730673617473746f026d6500791e02a2bcc49002f748cf633b058fabf9975dce37ae6383429819624a898a0e6c7f4931fd84ca7ba8120c00f220a9a71a799c8e91acd635a34281dc4bc33e0f046d6174740475736572105f626974636f696e2d7061796d656e740b6d617474636f72616c6c6f03636f6d000010000100000e1001ecff626974636f696e3a626331717a7477793678656e337a647474377a3076726761706d6a74667a3861636a6b6670356670376c3f6c6e6f3d6c6e6f317a7235717975677167736b726b37306b716d7571377633646e7232666e6d68756b7073396e386875743438766b7170716e736b743273767371776a616b70376b36707968746b7578773779326b716d73786c777275687a7176307a736e686839713374397868783339737563367173723037656b6d3565736479756d307736366d6e783876647175777670376470356a70376a337635637036616a3077333239666e6b7171763630713936737a356e6b726335723935716666783030327135337471646beb3878396d32746d7438356a74706d63796376666e727078336c723435683267376e6133736563377867756374667a7a636d386a6a71746a3579613237746536306a303376707430767139746d326e3979786c32686e67666e6d79676573613235733475347a6c78657771707670393478743772757234726878756e776b74686b39766c79336c6d356868307071763461796d6371656a6c6773736e6c707a776c6767796b6b616a7037796a73356a76723261676b79797063646c6a323830637934366a70796e73657a72636a326b7761326c797238787664366c666b706834787278746b327863336c7071046d6174740475736572105f626974636f696e2d7061796d656e740b6d617474636f72616c6c6f03636f6d00002e000100000e10006300100d0500000e1068ccc7d068ba3db826480b6d617474636f72616c6c6f03636f6d00f68a7e7a8f8643e433f854a733dd74db2a4ae01812ffaaed6d1243d7a665d518cf5b37c101d147329e5ba45d95fd1e8ca71e77894305e1081e7b0f442d20fdc90673617473746f026d6500002b000100000e1000245b360d022333b5ea25720720a8c54553c0641e8ccb8a917af20c694f10bf7ce3851e3f6e0673617473746f026d6500002b000100000e100024c4010d02a229c6d54c38b7bb723b48a6aceab1e7fdb6ae2a22b9b57c5ca6b942ed8ea2fe0673617473746f026d6500002e000100000e100096002b080200000e1068d1697c68b5abece2ad026d65006ed35281fc11d421c48a99a7c8b822442269ba75aa723517f93bd346c11ae9c23377a4d0ca9845a09fbed97fb3684219a197fb9bc9cbd7085fb7404c40a5d8bf6deacb0f6ab7036bf5ea979b0fd000a2da96da313b5d63bbe33efe58550af3ccccd1a107b87a6ee3e61abc92e6b87a300bcafd8f12e6c6197f3d4b82116749b0026d6500002b00010000bfd80024b12808027708c8a6d5d72b63214bbff50cb54553f7e07a1fa5e9074bd8d63c43102d8559026d6500002e00010000bfd80113002b08010001518068d0594068bf27b0b5690028415c2b258249314cf220c0631e898b98c786853de415c336421fbd0e2a4a50d64aeff8a369d0c0eb79b311b4c2732c1b902987986fe1ee230142fe2deccdc09647551f094e69a6ea8a813b0688b7cbbc846ecea7683c02ac45d0ff3cc2b6fda10233afdf963fa61c58a835684c7d708fab49efc38866675dec7787dbd8066492e2d77d70e6cd50893533ab80f2a2817a6476ad054ffad9c5dfdd68ecfece3c73eecc1fa0c2ac4c130014af201f11feef6788c8e91286a4279e06b491c55824a0718a2bf1775485c4f86ee834655e32be4a2f1b500d240008da68632c1134c21463151f5c5323944e2349536db8d822636eed2ec8fedb8c0f6692fcf066b59c000030000100005da101080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b5000030000100005da101080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83fc0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e66ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d87000030000100005da101080100030803010001b11b182a464c3adc6535aa59613bda7a61cac86945c20b773095941194f4b9f516e8bd924b1e50e3fe83918b51e54529d4e5a1e45303df8462241d5e05979979ae5bf9c6c598c08a496e17f3bd3732d5aebe62667b61db1bbe178f27ac99408165a230d6aee78348e6c67789541f845b2ada96667f8dd16ae44f9e260c4a138b3bb1015965ebe609434a06464bd7d29bac47c3017e83c0f89bca1a9e3bdd0813715f3484292df589bc632e27d37efc02837cb85d770d5bd53a36edc99a8294771aa93cf22406f5506c8cf850ed85c1a475dee5c2d3700b3f5631d903524b849995c20cb407ed411f70b428ae3d642716fe239335aa961a752e67fb6dca0bf729000030000100005da101080100030803010001b6aec4b48567e2925a2d9c4fa4c96e6dddf86215a9bd8dd579c38ccb1199ed1be89946a7f72fc2633909a2792d0eed1b5afb2ee4c78d865a76d6cd9369d999c96af6be0a2274b8f2e9e0a0065bd20257570f08bc14c16f5616426881a83dbce6926e391c138a2ec317efa7349264de2e791c9b7d4a6048ee6eedf27bf1ece398ff0d229f18377cb1f6b98d1228ef217b8146c0c73851b89a6fc37c621ca187e16428a743ffea0072e185ef93e39525cee3ad01e0c94d2e511c8c313322c29ab91631e1856049a36898684c3056e5997473816fb547acb0be6e660bdfa89a5cb28b3669d8625f3f018c7b3b8a4860e774ee8261811ce7f96c461bc162c1a374f300002e000100005da10113003008000002a30068cdee8068b23f004f66001c5875f402770a5fe9251e7be7783b6d0545cb59ecad7d25cb5ce75ad583c47f809ecbe168ebfc57dee0e0eca8f6b92f32fb8cf3808c95640ae8e7fcd11b57d948b3b2749ae53b799fdd665d2b37a179401afda48534952859f22884a9cb9526e147fb867b7cd1463004a0385e9ad278aa41a9b63405d636733dc822f6a8b17d9eafc00e08717d558c6d3a3315c6c2ff3479b537290fe5ce9f1b280894951c5ec31305ebfa60260354cfc340ffe8d9b809a440ea9cdd8e4e14cbefec6c7f3967ab7776f7b1bc13589596b1f6d60176d3223126bac85abb2b55cb30a5d0615d6147a5dafb841a5b7ea1c1580b1a6b3dcf7607d12e19d2971aaf8747fdab1c42bb026d65000030000100000db900880100030803010001b36eee22bd8e610570cd88bfc3fedafa006a58b9714432aa3a6f9dd39a905c4e86aa1cdf5827119c81e1245d94ee4838ae22f05cc922ca30122aefa4da19d90a965b4317071b9331187f5cf4eb570dbd8e01987c2593a85b92e0440c635d15da13405f6ca7d78289ef0d6fe4716b8b62abd18dc07b0a9edd54182353ef836539026d65000030000100000db901080101030803010001c103be3a2aa47686ab01ba1b23799ff108d0c0530dfe35cebdd320b7abc851d1abf191378d155127e17fb029628385482b34ac3b042093d6097574b36ee277e31d20003272871bc76d1762dab33397eaae97d853932da5a96886a1b7c61bc52fcd1f1f23c7026a48fa1b190cb8b97d42b45b49948c45187efec3c7867812627a0220e5497c36ee4e92452fb5c1bda2dceaebf71c0e3909a61a5d6498dfc41c71cd0412dbbf442e43c378c9fb4043a1523cfd7ce320ce29fce606db73a8c78150b9808db8bb71898858d7a48ead8870f364b6e271ac642fe3160de3bc44b5a89ccf9e21e2ae5a877253db495f611a8a16a657f7ad9aeb906d5bc9c86f2883b5ed026d65000030000100000db900880100030803010001bfe96cdfe309deee4c579edbbfb50264719c35e25f64a525f81fe2479be4a907bfa9ce8b048ec167217690a145208507367cfec4ab4f9726cf55ecb79bf287836df0e0e946463a56e01b1a7d2e98681274f42ceb5817b1e253920b50f2e63f4be1a7c41f948a4a7235259a58eb0a9e4ccca370e2b3d363e4c289b897ffa329ab026d6500002e000100000db901160030080100000e1068d1697c68b5abecb128026d65005c91285cf473abf2c412efd0459436d9a291d1462928b3fcb8b30ea6d0d817e03dc8fe06994cfffad8ce447e08d85689e8c0966eac684716d98b4d116c08004b38bdbbec00b943f0afcf1c2b98fa4c8c36ded6823d99b61d96251b337037708ab2786ae66c48f08a70cc4d00b4dfbe44ac192c6c716470de238476913ae9574693514cf6ef3cd90b072127d42a2bf12ab871332a548a73bfd9d72479b90af179692389722fab448b23cd03ca8503a5e70857e644f8a29a4a15918a5a8cd317526b1d0ec0065b15da6a3021e6543f623887e5f099df3ddf8dd75bcaa355ed03d3e3de982359a6a93eca7def06797b12e63a0ffa6dc17e620dd13b6a0d2ac25df00673617473746f026d65000030000100000c8d00440100030dedcbe3954643072571e6c4c163cfe9ef330f5e430a3e6ca5eb76a9c97d1e3fcb9cba6a6a9ea371474b27c3d8ebb3a9ad9f1006be07d5155d669fdc7cc0db4d6a0673617473746f026d65000030000100000c8d00440101030d79bca014d652db03985a4edc2ada39c35f7daf8b86656ba6cd2df96f1da8c05f81d584aad62ee3c42ac7cbd29c5d35b9fa0b3d568a556ae9794d8cb02bae1bcb0673617473746f026d6500002e000100000c8d005d00300d0200093a8068cd0e3168ba8419c4010673617473746f026d65007a17319b99137fb51bb57a513cd9fd257130de52cc9279697e727e1e95a0301653a1ea782e2d8a43d9c69528491a2e088a184128409ed0e3078597fd3732d5a30b6d617474636f72616c6c6f03636f6d00002b0001000026610024e2f50d02f0e161567d468087ff27b051abc94476178a7cb635da1aa705e05c77ca81de520b6d617474636f72616c6c6f03636f6d00002e0001000026610057002b0d020001518068c67a0468bd2f1c504103636f6d0021c40cf90af28c2fb2fd35ce8632ed73edcf43bee374fb2b54944a9e8e845d08da67afb417d3014894ac2a92cf6a73be53d7df516a298d63447af8588ccee3e703636f6d00002b00010000506600244d060d028acbb0cd28f41250a80a491389424d341522d946b0da0c0291f2d3d771d7805a03636f6d00002e0001000050660113002b08010001518068cf865068be54c0b56900a9e8604de5bb97b53b31029218bd6dce5e68cdc0bd577fd3a3def5107e17b108679df22104a4f842ecfee4ab6ee14fbd7169b9e4fc9545dd00b21b920f41f40e8b5ece643975dd26f930acdc77e9495acd4507a7b22c02c4f048dadb3d2db607d46720ede2024be8a450ab98e2cae38a594603c73bce8617b9c0ca4f303de8d09606389530fb45ec20e9e6df775a72f1b76e47ba3c3780e1a5d7a27e77645f298efe1c397f31cc9f86151216627bc7bfbf265ac5a563805db62c5df2ede65ccf1c5c3f25054d73b5b9095238d38a39e30d9c2b0ae17d8d93ed6764d452d4a3141c0355d89f261d46e1f3a37857345e5220fadbeb10c9ed234cd03adfe55a04fc03636f6d00003000010000382100440100030df17b60fb56d522f8634153e785c0a978532ea76de39d34bb356d3d042e07f29f7b992176cc83acef7b78ea750425203b18f2b8228b3cdd2bc7eb13c3e3035a7e03636f6d00003000010000382100440101030db71f0465101ddbe2bf0c9455d12fa16c1cda44f4bf1ba2553418ad1f3aa9b06973f21b84eb532cf4035ee8d4832ca26d89306a7d32560c0cb0129d450ac1083503636f6d00002e000100003821005700300d010001518068c6cafb68b3034f4d0603636f6d0096cb2d4c67b93febc13dff1cdea2ab3d7669bc767127cb975f1d2ff4a94b9c15ca83d6ae9c93bde066d08095c2d0bffde30b4aea0a94ad9902693de313cb2b390b6d617474636f72616c6c6f03636f6d00003000010000546000440100030d27ac3c16d55694869003db8f7ee177d74690a6ca1e0d719e78fe9a6a2029bb2183205b6723ca5f4d63b6bb07c5d5a35fef5907eaa22accb0435d0151e13a01cf0b6d617474636f72616c6c6f03636f6d00003000010000546000440100030d8b1cf07c86f18c19c8c3146db093893648dcc1ab5fb79e99ccbab4aa06f98d52ac27b92e215d9da98d7535f3c2ce038fbb9d41b9c63d3845d444feffc1f71ed70b6d617474636f72616c6c6f03636f6d00003000010000546000440101030dec7c1fa1752495c42d2224eace96ed74144e9cb811608dd91594974bdc723fdc5b38a37c3340f1deca68a7ec82248822954b2994de5ac99ff6e9db95fd42c94b0b6d617474636f72616c6c6f03636f6d00002e000100005460006300300d0200093a8068cd0b5a68ba8142e2f50b6d617474636f72616c6c6f03636f6d004299251a06613ed7b0d6d65c41c2df2694730e81bc9f6d7266304cbfb6721ac4cc91ba71eb1eded7d351e996c0ffaaac566829474b5bd0d9e0a0c057928d47ef"}]),
        # Getinfo is version dependent and path dependent
        Rewriter("getinfo",
                 "example:getinfo#1",
                 [],
                 [{"alias": "SILENTARTIST-" + CLN_NEXT_VERSION},
                  {"version": os.getenv('CLN_NEXT_VERSION')},
                  {"lightning-dir": "/home/rusty/.lightning/regtest"},
                  {"binding": [{"port": 30003}]}]),
        # Commando listpeers is port dependent, so we clean it up.
        Rewriter("commando",
                 "example:commando#2",
                 [],
                 [{"peers": [{"netaddr": ["127.0.0.1:30005"]}]}]),
        # Connect is port dependent, so we clean it up.
        Rewriter("connect",
                 "example:connect#1",
                 [{"port": 30003}],
                 [{"address": {"port": 30003}}]),
        # Connect is port dependent, so we clean it up.
        Rewriter("connect",
                 "example:connect#2",
                 [{"port": 30005}],
                 [{"address": {"port": 30005}}]),
        # Logs are high-variance
        Rewriter("getlog",
                 "example:getlog#1",
                 [],
                 [{"bytes_used": 3271748}]),
        # listconfigs exposes lightning-dir paths, aliases
        Rewriter("listconfigs",
                 "example:listconfigs#3",
                 [],
                 [{"configs": {"lightning-dir": {"value_str": "/home/rusty/.lightning/regtest"}}},
                  {"configs": {"alias": {"value_str": "SILENTARTIST-" + CLN_NEXT_VERSION}}},
                  {"configs": {"autoclean-expiredinvoices-age": {"source": "/home/rusty/.lightning/regtest/config.setconfig:2"}}},
                  {"configs": {"pid-file": {"value_str": "/home/rusty/.lightning/lightningd-regtest.pid"}}},
                  {"configs": {"min-capacity-sat": {"source": "/home/rusty/.lightning/regtest/config.setconfig:3"}}},
                  {"configs": {"log-file": {"values_str": ["-", "/home/rusty/.lightning/log"]}}},
                  {"configs": {"addr": {"values_str": ["127.0.0.1:30003"]}}},
                  {"configs": {"grpc-port": {"value_int": 30004}}},
                  {"configs": {"dev-save-plugin-io": {"value_str": "/tmp/plugin-io"}}},
                  {"configs": {"bitcoin-datadir": {"value_str": "/var/lib/bitcoind"}}},
                  {"configs": {"bitcoin-rpcport": {"value_int": 8332}}}]),
        # FIXME: Why do these vary?
        Rewriter("listhtlcs",
                 "example:listhtlcs#1",
                 [],
                 [{"htlcs": [{}] * 1 + [{"updated_index": 95}] + [{}] * 8 + [{"updated_index": 96}] + [{}] * 7 + [{"updated_index": 170}] + [{"updated_index": 171}] + [{}] * 3}]),
        # listnodes' aliases are version dependent
        Rewriter("listnodes",
                 "example:listnodes#1",
                 [],
                 [{"nodes": [{"alias": "HOPPINGFIRE-" + CLN_NEXT_VERSION}]}]),
        Rewriter("listnodes",
                 "example:listnodes#2",
                 [],
                 [{"nodes": [{"alias": "SILENTARTIST-" + CLN_NEXT_VERSION},
                             {"alias": "JUNIORBEAM-" + CLN_NEXT_VERSION},
                             {"alias": "HOPPINGFIRE-" + CLN_NEXT_VERSION},
                             {"alias": "JUNIORFELONY-" + CLN_NEXT_VERSION}]}]),
        # FIXME: These due to l1's different channel ordering maybe?
        Rewriter("listpeerchannels",
                 "example:listpeerchannels#1",
                 [],
                 [{"channels": [{"scratch_txid": "f8042b0e29badb6450d57a8065a9c05d1a86cb8cd43d775d23bd3c8e3d180bd7"}]}]),
        Rewriter("listpeerchannels",
                 "example:listpeerchannels#2",
                 [],
                 [{"channels": [{"scratch_txid": "f8042b0e29badb6450d57a8065a9c05d1a86cb8cd43d775d23bd3c8e3d180bd7"}, {}, {}]}]),
        # Ephemeral ports used when they connect to us
        Rewriter("listpeers",
                 "example:listpeers#1",
                 [],
                 [{"peers": [{"netaddr": ["127.0.0.1:30005"]}]}]),
        Rewriter("listpeers",
                 "example:listpeers#2",
                 [],
                 [{"peers": [{"netaddr": ["127.0.0.1:30007"]},
                             {"netaddr": ["127.0.0.1:30001"]},
                             {"netaddr": ["127.0.0.1:30005"]}]}]),
        # setconfig also exposes paths
        Rewriter("setconfig",
                 "example:setconfig#1",
                 [],
                 [{"config": {"source": "/home/rusty/.lightning/regtest/config.setconfig:2"}},
                  {"config": {"plugin": "/usr/local/libexec/plugins/autoclean"}}]),
        Rewriter("setconfig",
                 "example:setconfig#2",
                 [],
                 [{"config": {"source": "/home/rusty/.lightning/regtest/config.setconfig:3"}}]),
        # FIXME: SCB backup shouldn't save port for incoming connections
        Rewriter("staticbackup",
                 "example:staticbackup#1",
                 [],
                 [{"scb": canned_scbs}]),
        # last_stable_connection is timing-sensitive and flickers between runs.
        Rewriter("listclosedchannels",
                 "example:listclosedchannels#1",
                 [],
                 [{"closedchannels": [{"last_stable_connection": 1738000000}, {}]}]),
        Rewriter("fundchannel",
                 "example:fundchannel#1",
                 [],
                 [{"tx": canned_txs[0]},
                  {"txid": canned_txids[0]}]),
        Rewriter("fundchannel",
                 "example:fundchannel#2",
                 [],
                 [{"tx": canned_txs[1]},
                  {"txid": canned_txids[1]}]),
        Rewriter("multifundchannel",
                 "example:multifundchannel#1",
                 [{"destinations": [
                     {"id": "03cecbfdc68544cc596223b68ce0710c9e5d2c9cb317ee07822d95079acc703d31@127.0.0.1:30005"},
                     {"id": "02287bfac8b99b35477ebe9334eede1e32b189e24644eb701c079614712331cec0@127.0.0.1:30007"},
                     {"id": "0258f3ff3e0853ccc09f6fe89823056d7c0c55c95fab97674df5e1ad97a72f6265@127.0.0.1:30009"},
                 ]}],
                 []),
        Rewriter("multifundchannel",
                 "example:multifundchannel#2",
                 [{"destinations": [
                     {"id": "03cecbfdc68544cc596223b68ce0710c9e5d2c9cb317ee07822d95079acc703d31@127.0.0.1:30005"},
                     {"id": "02287bfac8b99b35477ebe9334eede1e32b189e24644eb701c079614712331cec0@127.0.0.1:30007"},
                     {"id": "038194b5f32bdf0aa59812c86c4ef7ad2f294104fa027d1ace9b469bb6f88cf37b@127.0.0.1:30001"},
                 ]}],
                 []),
        Rewriter("sendpsbt",
                 "example:sendpsbt#1",
                 [{"psbt": canned_psbts[0]}],
                 [{"tx": canned_txs[2]},
                  {"txid": canned_txids[2]}]),
    ]

    # Canonicalize recover_channel request:
    examples['recoverchannel']['examples'][0]['request']['params']['scb'] = canned_scbs

    # Canonicalize plugin paths, order of plugin options
    lc_response = examples['listconfigs']['examples'][2]['response']
    lc_response['configs'] = fixup_listconfigs(lc_response['configs'])

    # Canonicalize plugin paths in plugin start/stop/list examples
    fixup_plugin(examples['plugin']['examples'])
    fixup_listnetworkevents(examples['listnetworkevents']['examples'])

    for rw in rewrites:
        rewrite_example(examples, rw)


def sort_examples(examples: Dict[str, Any]):
    """Some examples are non-deterministic in their ordering, so we sort them to make the output stable across runs."""
    # Sort lists whose internal order races across runs.

    # Sort by scid as an arbitrary field.
    lpc_response = examples['listpeerchannels']['examples'][1]['response']
    lpc_response['channels'].sort(key=lambda c: c['short_channel_id'])

    bklae = examples['bkpr-listaccountevents']['examples'][1]['response']
    events = bklae['events']

    def channel_key(e):
        # 'account' identifies the channel directly; 'external' entries
        # use 'origin' to point back at the channel that produced them.
        return e.get('account') if e.get('account') != 'external' else e.get('origin', '')

    clusters = {}
    order = []
    for e in events:
        k = channel_key(e)
        if k not in clusters:
            clusters[k] = []
            order.append(k)
        clusters[k].append(e)

    # Order clusters by the stable channel key itself
    new_events = []
    for k in sorted(order):
        new_events.extend(clusters[k])

    base_ts = events[0].get('timestamp', 1738000019) if events else 1738000019
    for i, e in enumerate(new_events):
        e['timestamp'] = base_ts + i

    bklae['events'] = new_events

    # bkpr-listincome#1 and #2: same race, same fix -- group income events
    # by the channel's stable account/origin id.
    for idx in (0, 1):
        bkli = examples['bkpr-listincome']['examples'][idx]['response']
        income_events = bkli['income_events']
        income_clusters, income_order = {}, []
        for e in income_events:
            k = e.get('account') if e.get('account') != 'external' else e.get('origin', '')
            income_clusters.setdefault(k, [])
            if k not in income_order:
                income_order.append(k)
            income_clusters[k].append(e)
        new_income_events = []
        for k in sorted(income_order):
            new_income_events.extend(income_clusters[k])
        base_ts = income_events[0].get('timestamp', 1738000019) if income_events else 1738000019
        for i, e in enumerate(new_income_events):
            e['timestamp'] = base_ts + i
        bkli['income_events'] = new_income_events

    # listtransactions#1: transaction ordering is non-deterministic and keeping last 5 txs.
    lt = examples['listtransactions']['examples'][0]['response']
    lt['transactions'] = lt['transactions'][-5:]
    lt['transactions'].sort(key=lambda t: (t.get('blockheight', 0), t.get('txindex', 0), t.get('hash', '')))

    # listchannels#2: gossip propagation order varies.
    lc = examples['listchannels']['examples'][1]['response']
    lc['channels'].sort(key=lambda c: (c.get('short_channel_id', ''), c.get('source', '')))

    # listchannelmoves#1: debit/credit lines for one forward are posted by two
    # racing hooks (even timestamp order isn't fixed). Group by payment_hash.
    lcm = examples['listchannelmoves']['examples'][0]['response']
    moves = lcm['channelmoves']

    # Stable-sort by payment_hash (preserves cross-forward order).
    moves_by_hash = {}
    order = []
    for m in moves:
        h = m.get('payment_hash', '')
        if h not in moves_by_hash:
            moves_by_hash[h] = []
            order.append(h)
        moves_by_hash[h].append(m)

    new_moves = []
    for h in order:
        group = sorted(moves_by_hash[h], key=lambda m: m.get('account_id', ''))
        new_moves.extend(group)

    base_ts = moves[0].get('timestamp', 1738000000) if moves else 1738000000
    for i, mv in enumerate(new_moves):
        mv['created_index'] = i + 1
        mv['timestamp'] = base_ts + i

    lcm['channelmoves'] = new_moves

    # listforwards#2: a local_failed attempt and a settled forward race for
    # created_index. Sort by in_htlc_id, which is fixed per-HTLC.
    lf = examples['listforwards']['examples'][1]['response']
    lf['forwards'].sort(key=lambda f: (f.get('in_channel', ''), f.get('in_htlc_id', 0)))
    for i, fwd in enumerate(lf['forwards']):
        fwd['created_index'] = i + 1

    # listhtlcs#1: two HTLCs on the same channel settle out of order (ADD/REMOVE
    # revocation race). Sort by HTLC id, then renumber created_index to match.
    lh = examples['listhtlcs']['examples'][0]['response']
    lh['htlcs'].sort(key=lambda h: h.get('id', 0))
    base_idx = min(h.get('created_index', 0) for h in lh['htlcs']) if lh['htlcs'] else 0
    for i, htlc in enumerate(lh['htlcs']):
        htlc['created_index'] = base_idx + i


def update_examples_in_schema_files():
    """Update examples in JSON schema files"""
    sort_examples(EXAMPLES_JSON)
    rewrite_examples(EXAMPLES_JSON)
    try:
        updated_examples = {}
        for method, method_examples in EXAMPLES_JSON.items():
            try:
                file_path = os.path.join(CWD, 'doc', 'schemas', f'{method}.json') if method != 'sql' else os.path.join(CWD, 'doc', 'schemas', f'{method}-template.json')
                logger.info(f'Updating examples for {method} in file {file_path}')
                with open(file_path, 'r+', encoding='utf-8') as file:
                    data = json.load(file)
                    updated_examples[method] = method_examples['examples']
                    data['examples'] = updated_examples[method]
                    file.seek(0)
                    json.dump(data, file, indent=2, ensure_ascii=False)
                    file.write('\n')
                    file.truncate()
            except FileNotFoundError as fnf_error:
                logger.error(f'File not found error {fnf_error} for {file_path}')
                raise
            except Exception as e:
                logger.error(f'Error saving example in file {file_path}: {e}')
                raise
    except Exception as e:
        logger.error(f'Error updating examples in schema files: {e}')
        raise

    logger.info(f'Updated All Examples in Schema Files!')
    return None


def update_example(node, method, params, response=None, description=None):
    """Add example request, response and other details in json array for future use"""
    method_examples = EXAMPLES_JSON.get(method, {'examples': []})
    method_id = len(method_examples['examples']) + 1
    req = {
        'id': f'example:{method}#{method_id}',
        'method': method,
        'params': params
    }
    logger.info(f'Method \'{method}\', Params {params}')
    # Execute the RPC call and get the response
    if response is None:
        response = node.rpc.call(method, params)
    logger.info(f'{method} response: {response}')
    # Return response without updating the file because user doesn't want to update the example
    # Executing the method and returning the response is useful for further example updates
    if method not in REGENERATING_RPCS:
        return response
    else:
        method_examples['examples'].append({'request': req, 'response': response} if description is None else {'description': description, 'request': req, 'response': response})
        EXAMPLES_JSON[method] = method_examples
    logger.info(f'Updated {method}#{method_id} example json')
    return response


def setup_test_nodes(node_factory, bitcoind, regenerate_blockchain, fake_rateserver):
    """Sets up six test nodes for various transaction scenarios:
        l1, l2, l3 for transactions and forwards
        l4 for complex transactions (sendpayment, keysend, renepay)
        l5 for keysend with routehints and channel backup & recovery
        l5, l6 for backup and recovery
        l7, l8 for splicing (added later)
        l9, l10 for low level fundchannel examples (added later)
        l11, l12 for low level openchannel examples (added later)
        l13 for recover (added later)
        l14, l15 for splicein/spliceout (added last)
        l1->l2, l2->l3, l3->l4, l2->l5 (unannounced), l9->l10, l11->l12
        l1.info['id']: 038194b5f32bdf0aa59812c86c4ef7ad2f294104fa027d1ace9b469bb6f88cf37b
        l2.info['id']: 033845802d25b4e074ccfd7cd8b339a41dc75bf9978a034800444b51d42b07799a
        l3.info['id']: 03cecbfdc68544cc596223b68ce0710c9e5d2c9cb317ee07822d95079acc703d31
        l4.info['id']: 02287bfac8b99b35477ebe9334eede1e32b189e24644eb701c079614712331cec0
        l5.info['id']: 0258f3ff3e0853ccc09f6fe89823056d7c0c55c95fab97674df5e1ad97a72f6265
        l6.info['id']: 02186115cb7e93e2cb4d9d9fe7a9cf5ff7a5784bfdda4f164ff041655e4bcd4fd0
    """
    try:
        options = [
            {
                'experimental-dual-fund': None,
                'may_reconnect': True,
                'dev-hsmd-no-preapprove-check': None,
                'dev-no-plugin-checksum': None,
                'dev-no-version-checks': None,
                'allow-deprecated-apis': True,
                'allow_bad_gossip': True,
                'log-level': 'debug',
                'broken_log': '.*',
                'dev-bitcoind-poll': 3,    # Default 1; increased to avoid rpc failures
                'no_entropy': True,
                'base_port': BASE_PORTNUM,
            }.copy()
            for i in range(6)
        ]
        # l3 uses a local fake rate source instead of live exchanges, so the
        # currencyrate examples come out the same on every run.
        options[2]["currencyrate-disable-source"] = ALL_RESOURCES
        options[2]["currencyrate-add-source"] = [
            f"fast,{fake_rateserver['url']}/fast,price",
        ]
        l1, l2, l3, l4, l5, l6 = node_factory.get_nodes(6, opts=options)
        # Upgrade wallet
        # Write the data/p2sh_wallet_hsm_secret to the hsm_path, so node can spend funds at p2sh_wrapped_addr
        p2sh_wrapped_addr = '2N2V4ee2vMkiXe5FSkRqFjQhiS9hKqNytv3'
        update_example(node=l1, method='upgradewallet', params={})
        bitcoind.send_and_mine_block(p2sh_wrapped_addr, 20000000)
        bitcoind.generate_block(6)
        sync_blockheight(bitcoind, [l1, l2, l3, l4, l5, l6])
        # Doing it with 'reserved ok' should have 1. We use a big feerate so we can get over the RBF hump
        update_example(node=l1, method='upgradewallet', params={'feerate': 'urgent', 'reservedok': True})

        # Fund node wallets for further transactions
        fund_nodes = [l1, l2, l3, l4, l5]
        for node in fund_nodes:
            node.fundwallet(FUND_WALLET_AMOUNT_SAT)
        # Connect nodes and fund channels
        sync_blockheight(bitcoind, [l1, l2, l3, l4, l5, l6])
        update_example(node=l2, method='getinfo', params={})
        update_example(node=l1, method='connect', params={'id': l2.info['id'], 'host': 'localhost', 'port': l2.daemon.port})
        update_example(node=l2, method='connect', params={'id': l3.info['id'], 'host': 'localhost', 'port': l3.daemon.port})
        l3.rpc.connect(l4.info['id'], 'localhost', l4.port)
        l2.rpc.connect(l5.info['id'], 'localhost', l5.port)
        c12, c12res = l1.fundchannel(l2, FUND_CHANNEL_AMOUNT_SAT)
        sync_blockheight(bitcoind, [l1, l2, l3, l4, l5, l6])
        c23, c23res = l2.fundchannel(l3, FUND_CHANNEL_AMOUNT_SAT)
        sync_blockheight(bitcoind, [l1, l2, l3, l4, l5, l6])
        c34, c34res = l3.fundchannel(l4, FUND_CHANNEL_AMOUNT_SAT)
        register_wallet_tx(l3, c34res.get('txid'))
        sync_blockheight(bitcoind, [l1, l2, l3, l4, l5, l6])
        c25, c25res = l2.fundchannel(l5, announce_channel=False)
        mine_funding_to_announce(bitcoind, [l1, l2, l3, l4])
        sync_blockheight(bitcoind, [l1, l2, l3, l4, l5, l6])
        l1.wait_channel_active(c12)
        l1.wait_channel_active(c23)
        l1.wait_channel_active(c34)
        # Balance these newly opened channels
        l1.rpc.pay(l2.rpc.invoice('500000sat', 'lbl balance l1 to l2', 'description send some sats l1 to l2')['bolt11'])
        l2.rpc.pay(l3.rpc.invoice('500000sat', 'lbl balance l2 to l3', 'description send some sats l2 to l3')['bolt11'])
        l2.rpc.pay(l5.rpc.invoice('500000sat', 'lbl balance l2 to l5', 'description send some sats l2 to l5')['bolt11'])
        l3.rpc.pay(l4.rpc.invoice('500000sat', 'lbl balance l3 to l4', 'description send some sats l3 to l4')['bolt11'])
        return l1, l2, l3, l4, l5, l6, c12, c23, c25
    except Exception as e:
        logger.error(f'Error in setting up nodes: {e}')
        raise


def generate_transactions_examples(l1, l2, l3, l4, l5, c25, bitcoind):
    """Generate examples for various transactions and forwards"""
    try:
        logger.info('Simple Transactions Start...')
        # Simple Transactions by creating invoices, paying invoices, keysends
        inv_l31 = update_example(node=l3, method='invoice', params={'amount_msat': 10**4, 'label': 'lbl_l31', 'description': 'Invoice description l31'})
        route_l1_l3 = update_example(node=l1, method='getroute', params={'id': l3.info['id'], 'amount_msat': 10**4, 'riskfactor': 1})['route']
        inv_l32 = update_example(node=l3, method='invoice', params={'amount_msat': '50000msat', 'label': 'lbl_l32', 'description': 'l32 description'})
        update_example(node=l2, method='getroute', params={'id': l4.info['id'], 'amount_msat': 500000, 'riskfactor': 10, 'cltv': 9})['route']
        update_example(node=l1, method='sendpay', params={'route': route_l1_l3, 'payment_hash': inv_l31['payment_hash'], 'payment_secret': inv_l31['payment_secret']})
        update_example(node=l1, method='waitsendpay', params={'payment_hash': inv_l31['payment_hash']})
        update_example(node=l1, method='keysend', params={'destination': l3.info['id'], 'amount_msat': 10000})
        update_example(node=l1, method='keysend', params={'destination': l4.info['id'], 'amount_msat': 10000000, 'extratlvs': {'133773310': '68656c6c6f776f726c64', '133773312': '66696c7465726d65'}})
        # l3->l4 rather than l1->l4: it rides their direct channel, so it adds
        # no HTLC to c12 and no forward to l2, leaving listhtlcs' fixed-length
        # rewrite patch (and _merge_list's assert on it) intact.  It does add
        # channel moves to l3's ledger, which bkpr-* regenerate on their own.
        update_example(node=l3, method='xkeysend', params={'destination': l4.info['id'], 'amount_msat': 10000000, 'label': 'This is an xkeysend amount', 'maxfee': '500sat'})
        scid = only_one([channel for channel in l2.rpc.listpeerchannels()['channels'] if channel['peer_id'] == l3.info['id']])['alias']['remote']
        routehints = [[{
            'scid': scid,
            'id': l2.info['id'],
            'feebase': '1msat',
            'feeprop': 10,
            'expirydelta': 9,
        }]]
        update_example(node=l1, method='keysend', params={'destination': l3.info['id'], 'amount_msat': 10000, 'routehints': routehints})
        inv_l11 = l1.rpc.invoice('10000msat', 'lbl_l11', 'l11 description')
        inv_l21 = l2.rpc.invoice('any', 'lbl_l21', 'l21 description')
        inv_l22 = l2.rpc.invoice('200000msat', 'lbl_l22', 'l22 description')
        inv_l33 = l3.rpc.invoice('100000msat', 'lbl_l33', 'l33 description')
        inv_l34 = l3.rpc.invoice(4000, 'failed', 'failed description')
        update_example(node=l1, method='pay', params=[inv_l32['bolt11']])
        update_example(node=l2, method='pay', params={'bolt11': inv_l33['bolt11']})

        # Serialize before proceeding: payments settle asynchronously across
        # hops, and downstream examples (listhtlcs, listchannelmoves, bkpr-*)
        # read the same ledger -- without this wait they'd race in-flight HTLCs.
        wait_for_htlcs_settled([l1, l2, l3, l4, l5])

        inv_l41 = l4.rpc.invoice('10000msat', 'test_xpay_simple', 'test_xpay_simple bolt11')
        update_example(node=l1, method='xpay', params=[inv_l41['bolt11']])
        offer_l11 = l1.rpc.offer('any')
        inv_l14 = l1.rpc.fetchinvoice(offer_l11['bolt12'], '1000msat')
        update_example(node=l1, method='xpay', params={'invstring': inv_l14['invoice']})
        wait_for_htlcs_settled([l1, l2, l3, l4, l5])
        blockheight = l1.rpc.getinfo()['blockheight']
        amt = 10**3
        route = l1.rpc.getroute(l4.info['id'], amt, 10)['route']
        inv = l4.rpc.invoice(amt, "lbl l4", "desc l4")
        first_hop = route[0]
        sendonion_hops = []
        i = 1
        for h, n in zip(route[:-1], route[1:]):
            sendonion_hops.append({'pubkey': h['id'], 'payload': serialize_payload_tlv(amt, 18 + 6, n['channel'], blockheight).hex()})
            i += 1
        sendonion_hops.append({'pubkey': route[-1]['id'], 'payload': serialize_payload_final_tlv(amt, 18, amt, blockheight, inv['payment_secret']).hex()})
        onion_res1 = update_example(node=l1, method='createonion', params={'hops': sendonion_hops, 'assocdata': inv['payment_hash']})
        update_example(node=l1, method='createonion', params={'hops': sendonion_hops, 'assocdata': inv['payment_hash'], 'session_key': '41' * 32})
        update_example(node=l1, method='sendonion', params={'onion': onion_res1['onion'], 'first_hop': first_hop, 'payment_hash': inv['payment_hash']})
        wait_for_htlcs_settled([l1, l2, l3, l4, l5])

        # Close channels examples
        update_example(node=l2, method='close', params={'id': l3.info['id'], 'unilateraltimeout': 1})
        address_l41 = l4.rpc.newaddr()
        c34res = update_example(node=l3, method='close', params={'id': l4.info['id'], 'destination': address_l41['bech32']})
        register_wallet_tx(l3, c34res.get('txid'))
        bitcoind.generate_block(1, wait_for_mempool=2)
        sync_blockheight(bitcoind, [l1, l2, l3, l4])

        # Channel 2 to 3 is closed, l1->l3 payment will fail where `failed` forward will be saved on l2
        l1.rpc.sendpay(route_l1_l3, inv_l34['payment_hash'], payment_secret=inv_l34['payment_secret'])
        with pytest.raises(RpcError):
            l1.rpc.waitsendpay(inv_l34['payment_hash'])

        # Reopen channels for further examples
        c23_2, c23res2 = l2.fundchannel(l3, FUND_CHANNEL_AMOUNT_SAT)
        c34_2, c34res2 = l3.fundchannel(l4, FUND_CHANNEL_AMOUNT_SAT)
        mine_funding_to_announce(bitcoind, [l3, l4])
        l2.wait_channel_active(c23_2)
        update_example(node=l2, method='setchannel', params={'id': c23_2, 'ignorefeelimits': True})
        update_example(node=l2, method='setchannel', params={'id': c25, 'feebase': 4000, 'feeppm': 300, 'enforcedelay': 0})

        # Those involved in the channel close will instaclose, so listchannels will differ.
        # Make sure everyone sees those new channels though.
        for n in [l1, l2, l3, l4]:
            wait_for(lambda: len(n.rpc.listchannels(c23_2)['channels']) == 2)
            wait_for(lambda: len(n.rpc.listchannels(c34_2)['channels']) == 2)

        # Some more invoices for signing and preapproving
        inv_l12 = l1.rpc.invoice(1000, 'label inv_l12', 'description inv_l12')
        inv_l24 = l2.rpc.invoice(123000, 'label inv_l24', 'description inv_l24', 3600)
        inv_l25 = l2.rpc.invoice(124000, 'label inv_l25', 'description inv_l25', 3600)
        inv_l26 = l2.rpc.invoice(125000, 'label inv_l26', 'description inv_l26', 3600)
        update_example(node=l2, method='signinvoice', params={'invstring': inv_l12['bolt11']})
        update_example(node=l3, method='signinvoice', params=[inv_l26['bolt11']])
        update_example(node=l1, method='preapprovekeysend', params={'destination': l2.info['id'], 'payment_hash': '00' * 32, 'amount_msat': 1000})
        update_example(node=l5, method='preapprovekeysend', params=[l5.info['id'], '01' * 32, 2000])
        update_example(node=l1, method='preapproveinvoice', params={'bolt11': inv_l24['bolt11']})
        update_example(node=l1, method='preapproveinvoice', params=[inv_l25['bolt11']])
        inv_req = update_example(node=l2, method='invoicerequest', params={'amount': 1000000, 'description': 'Simple test'})
        update_example(node=l1, method='sendinvoice', params={'invreq': inv_req['bolt12'], 'label': 'test sendinvoice'})
        inv_l13 = l1.rpc.invoice(amount_msat=100000, label='lbl_l13', description='l13 description', preimage='01' * 32)
        update_example(node=l2, method='createinvoice', params={'invstring': inv_l13['bolt11'], 'label': 'lbl_l13', 'preimage': '01' * 32})
        inv_l27 = l2.rpc.invoice(amt, 'test_injectpaymentonion1', 'test injectpaymentonion1 description')
        injectpaymentonion_hops = [
            {'pubkey': l1.info['id'],
             'payload': serialize_payload_tlv(1000, 18 + 6, first_scid(l1, l2), blockheight).hex()},
            {'pubkey': l2.info['id'],
             'payload': serialize_payload_final_tlv(1000, 18, 1000, blockheight, inv_l27['payment_secret']).hex()}]
        onion_res3 = l1.rpc.createonion(hops=injectpaymentonion_hops, assocdata=inv_l27['payment_hash'])
        update_example(node=l1, method='injectpaymentonion', params={
            'onion': onion_res3['onion'],
            'payment_hash': inv_l27['payment_hash'],
            'amount_msat': 1000,
            'cltv_expiry': blockheight + 18 + 6,
            'partid': 1,
            'groupid': 0})
        wait_for_htlcs_settled([l1, l2, l3, l4, l5])
        update_example(node=l1, method='fetchbip353', params={'address': 'send.some@satsto.me'}, description=['Example of fetching BIP-353 payment details.'])
        offer_l43 = l4.rpc.offer(amount='any', description='Simple test sendamount')
        send_amt = l3.rpc.sendamount(invstring=offer_l43['bolt12'], amount_msat='1000sat')
        update_example(node=l3, method='sendamount', params={'invstring': offer_l43['bolt12'], 'amount_msat': '1000sat'}, response=send_amt)
        logger.info('Simple Transactions Done!')
        return c23_2, c23res2, c34_2, inv_l11, inv_l21, inv_l22, inv_l31, inv_l32, inv_l34
    except Exception as e:
        logger.error(f'Error in generating transactions examples: {e}')
        raise


def generate_runes_examples(l1, l2, l3):
    """Covers all runes related examples"""
    try:
        logger.info('Runes Start...')
        # Runes
        trimmed_id = l1.info['id'][:20]
        rune_l21 = update_example(node=l2, method='createrune', params={}, description=['This creates a fresh rune which can do anything:'])
        rune_l22 = update_example(node=l2, method='createrune', params={'rune': rune_l21['rune'], 'restrictions': 'readonly'},
                                  description=['We can add restrictions to that rune, like so:',
                                               '',
                                               'The `readonly` restriction is a short-cut for two restrictions:',
                                               '',
                                               '1: `[\'method^list\', \'method^get\', \'method=summary\']`: You may call list, get or summary.',
                                               '',
                                               '2: `[\'method/listdatastore\']`: But not listdatastore: that contains sensitive stuff!'])
        update_example(node=l2, method='createrune', params={'rune': rune_l21['rune'], 'restrictions': [['method^list', 'method^get', 'method=summary'], ['method/listdatastore']]}, description=['We can do the same manually (readonly), like so:'])
        rune_l23 = update_example(node=l2, method='createrune', params={'restrictions': [[f'id^{trimmed_id}'], ['method=listpeers']]}, description=[f'This will allow the rune to be used for id starting with {trimmed_id}, and for the method listpeers:'])
        rune_l24 = update_example(node=l2, method='createrune', params={'restrictions': [['method=pay'], ['pnameamountmsat<10000']]}, description=['This will allow the rune to be used for the method pay, and for the parameter amount\\_msat to be less than 10000:'])
        update_example(node=l2, method='createrune', params={'restrictions': [[f'id={l1.info["id"]}'], ['method=listpeers'], ['pnum=1'], [f'pnameid={l1.info["id"]}', f'parr0={l1.info["id"]}']]}, description=["Let's create a rune which lets a specific peer run listpeers on themselves:"])
        rune_l25 = update_example(node=l2, method='createrune', params={'restrictions': [[f'id={l1.info["id"]}'], ['method=listpeers'], ['pnum=1'], [f'pnameid^{trimmed_id}', f'parr0^{trimmed_id}']]}, description=["This allows `listpeers` with 1 argument (`pnum=1`), which is either by name (`pnameid`), or position (`parr0`). We could shorten this in several ways: either allowing only positional or named parameters, or by testing the start of the parameters only. Here's an example which only checks the first 10 bytes of the `listpeers` parameter:"])
        update_example(node=l2, method='createrune', params=[rune_l25['rune'], [['time<"$(($(date +%s) + 24*60*60))"', 'rate=2']]], description=["Before we give this to our peer, let's add two more restrictions: that it only be usable for 24 hours from now (`time<`), and that it can only be used twice a minute (`rate=2`). `date +%s` can give us the current time in seconds:"])
        update_example(node=l2, method='createrune', params={'restrictions': [['method^list', 'method^get', 'method=summary', 'method=pay', 'method=xpay'], ['method/listdatastore'], ['method/pay', 'per=1day'], ['method/pay', 'pnameamount_msat<100000001'], ['method/xpay', 'per=1day'], ['method/xpay', 'pnameamount_msat<100000001']]},
                       description=['Now, let us create a rune with `read-only` restrictions, extended to only allow sending payments of `less than 100,000 sats per day` using either the `pay` or `xpay` method. Ideally, the condition would look something like:',
                                    '',
                                    '`[["method^list or method^get or ((method=pay or method=xpay) and per=1day and pnameamount\\_msat<100000001)"],["method/listdatastore"]]`.',
                                    '',
                                    'However, since brackets and AND conditions within OR are currently not supported for rune creation, we can restructure the conditions as follows:',
                                    '',
                                    '- method^list|method^get|method=summary|method=pay|method=xpay',
                                    '- method/listdatastore',
                                    '- method/pay|per=1day',
                                    '- method/pay|pnameamount\\_msat<100000001',
                                    '- method/xpay|per=1day',
                                    '- method/xpay|pnameamount\\_msat<100000001'])
        update_example(node=l1, method='commando', params={'peer_id': l2.info['id'], 'rune': rune_l21['rune'], 'method': 'newaddr', 'params': {'addresstype': 'p2tr'}})
        update_example(node=l1, method='commando', params={'peer_id': l2.info['id'], 'rune': rune_l23['rune'], 'method': 'listpeers', 'params': [l3.info['id']]})
        inv_l23 = l2.rpc.invoice('any', 'lbl_l23', 'l23 description')
        update_example(node=l1, method='commando', params={'peer_id': l2.info['id'], 'rune': rune_l24['rune'], 'method': 'pay', 'params': {'bolt11': inv_l23['bolt11'], 'amount_msat': 9900}})
        update_example(node=l2, method='checkrune', params={'nodeid': l2.info['id'], 'rune': rune_l22['rune'], 'method': 'listpeers', 'params': {}})
        update_example(node=l2, method='checkrune', params={'nodeid': l2.info['id'], 'rune': rune_l24['rune'], 'method': 'pay', 'params': {'amount_msat': 9999}})
        update_example(node=l2, method='showrunes', params={'rune': rune_l21['rune']})
        update_example(node=l2, method='showrunes', params={})
        update_example(node=l2, method='blacklistrune', params={'start': 1})
        update_example(node=l2, method='blacklistrune', params={'start': 0, 'end': 2})
        update_example(node=l2, method='blacklistrune', params={'start': 3, 'end': 4})
        update_example(node=l2, method='blacklistrune', params={'start': 3, 'relist': True},
                       description=['This undoes the blacklisting of rune 3 only'])

        logger.info('Runes Done!')
        return rune_l21
    except Exception as e:
        logger.error(f'Error in generating runes examples: {e}')
        raise


def generate_datastore_examples(l2):
    """Covers all datastore related examples"""
    try:
        logger.info('Datastore Start...')
        l2.rpc.datastore(key='somekey', hex='61', mode='create-or-append')
        l2.rpc.datastore(key=['test', 'name'], string='saving data to the store', mode='must-create')
        update_example(node=l2, method='datastore', params={'key': ['employee', 'index'], 'string': 'saving employee keys to the store', 'mode': 'must-create'})
        update_example(node=l2, method='datastore', params={'key': 'otherkey', 'string': 'other', 'mode': 'must-create'})
        update_example(node=l2, method='datastore', params={'key': 'otherkey', 'string': ' key: text to be appended to the otherkey', 'mode': 'must-append', 'generation': 0})
        update_example(node=l2, method='datastoreusage', params={})
        update_example(node=l2, method='datastoreusage', params={'key': ['test', 'name']})
        update_example(node=l2, method='datastoreusage', params={'key': 'otherkey'})
        update_example(node=l2, method='deldatastore', params={'key': ['test', 'name']})
        update_example(node=l2, method='deldatastore', params={'key': 'otherkey', 'generation': 1})
        logger.info('Datastore Done!')
    except Exception as e:
        logger.error(f'Error in generating datastore examples: {e}')
        raise


def generate_bookkeeper_examples(l2, l3, c23_2_chan_id):
    """Generates all bookkeeper rpc examples"""
    try:
        logger.info('Bookkeeper Start...')
        # Make sure all HTLCs/forwards are fully settled before reading off
        # the bookkeeper ledger: bkpr-* entries are appended in the order
        # settlement events are processed, so any in-flight HTLC here would
        # make these examples non-deterministic across runs.
        wait_for_htlcs_settled([l2, l3])
        update_example(node=l2, method='funderupdate', params={})
        update_example(node=l2, method='funderupdate', params={'policy': 'fixed', 'policy_mod': '50000sat', 'min_their_funding_msat': 1000, 'per_channel_min_msat': '1000sat', 'per_channel_max_msat': '500000sat', 'fund_probability': 100, 'fuzz_percent': 0, 'leases_only': False})
        update_example(node=l2, method='bkpr-inspect', params={'account': c23_2_chan_id})
        update_example(node=l2, method='bkpr-dumpincomecsv', params=['koinly', 'koinly.csv'])
        bkpr_channelsapy_res1 = l2.rpc.bkpr_channelsapy()
        fields = [
            ('utilization_out', '3{}.7060%'),
            ('utilization_out_initial', '5{}.5591%'),
            ('utilization_in', '1{}.0027%'),
            ('utilization_in_initial', '5{}.0081%'),
            ('apy_out', '0.008{}%'),
            ('apy_out_initial', '0.012{}%'),
            ('apy_in', '0.008{}%'),
            ('apy_in_initial', '0.025{}%'),
            ('apy_total', '0.016{}%'),
            ('apy_total_initial', '0.016{}%'),
        ]
        for i, channel in enumerate(bkpr_channelsapy_res1['channels_apy']):
            for key, pattern in fields:
                if key in channel:
                    channel[key] = pattern.format(i)
        update_example(node=l2, method='bkpr-channelsapy', params={}, response=bkpr_channelsapy_res1)

        # listincome and editing descriptions
        listincome_result = l3.rpc.bkpr_listincome(consolidate_fees=False)
        invoice = next((event for event in listincome_result['income_events'] if 'payment_id' in event), None)
        utxo_event = next((event for event in listincome_result['income_events'] if 'outpoint' in event), None)
        update_example(node=l3, method='bkpr-editdescriptionbypaymentid', params={'payment_id': invoice['payment_id'], 'description': 'edited invoice description from description send some sats l2 to l3'})
        # Try to edit a payment_id that does not exist
        update_example(node=l3, method='bkpr-editdescriptionbypaymentid', params={'payment_id': 'c000' + ('01' * 30), 'description': 'edited invoice description for non existing payment id'})
        update_example(node=l3, method='bkpr-editdescriptionbyoutpoint', params={'outpoint': utxo_event['outpoint'], 'description': 'edited utxo description'})
        # Try to edit an outpoint that does not exist
        update_example(node=l3, method='bkpr-editdescriptionbyoutpoint', params={'outpoint': 'abcd' + ('02' * 30) + ':1', 'description': 'edited utxo description for non existing outpoint'})

        update_example(node=l3, method='bkpr-listbalances', params={})

        bkprlistaccountevents_res1 = l3.rpc.bkpr_listaccountevents(c23_2_chan_id)
        update_example(node=l3, method='bkpr-listaccountevents', params=[c23_2_chan_id], response=bkprlistaccountevents_res1)
        bkprlistaccountevents_res2 = l3.rpc.bkpr_listaccountevents()
        update_example(node=l3, method='bkpr-listaccountevents', params={}, response=bkprlistaccountevents_res2)
        bkprlistincome_res1 = l3.rpc.bkpr_listincome(consolidate_fees=False)
        update_example(node=l3, method='bkpr-listincome', params={'consolidate_fees': False}, response=bkprlistincome_res1)
        bkprlistincome_res2 = l3.rpc.bkpr_listincome()
        update_example(node=l3, method='bkpr-listincome', params={}, response=bkprlistincome_res2)
        bkprreport_res = l3.rpc.bkpr_report(headers=["Date,Tag,Account,Description,Credit,Debit,BTC/USD,Credit (USD),Debit(USD)"],
                                            format="{utctime},{tag},{account},{description?Invoice description {description}:{outpoint?Onchain output {outpoint}:{txid?Onchain transaction {txid}}}},{credit?+{credit}:0},{debit?-{debit}:0},{currencyrate},${currencycredit},${currencydebit}",
                                            escape="csv")
        update_example(node=l3, method='bkpr-report', params={'headers': ["Date,Tag,Account,Description,Credit,Debit,BTC/USD,Credit (USD),Debit(USD)"],
                                                              'format': "{utctime},{tag},{account},{description?Invoice description {description}:{outpoint?Onchain output {outpoint}:{txid?Onchain transaction {txid}}}},{credit?+{credit}:0},{debit?-{debit}:0},{currencyrate},${currencycredit},${currencydebit}",
                                                              'escape': 'csv'}, response=bkprreport_res)
        logger.info('Bookkeeper Done!')
    except Exception as e:
        logger.error(f'Error in generating bookkeeper examples: {e}')
        raise


def generate_coinmvt_examples(l2):
    """Generates listchannelmoves and listchainmoves rpc examples"""
    try:
        logger.info('listcoinmoves Start...')
        update_example(node=l2, method='listchainmoves', params={})
        update_example(node=l2, method='listchainmoves', params={'index': 'created', 'start': 10})
        update_example(node=l2, method='listchannelmoves', params={})
        update_example(node=l2, method='listchannelmoves', params={'index': 'created', 'start': 10, 'limit': 2})
    except Exception as e:
        logger.error(f'Error in generating coinmoves examples: {e}')
        raise


def generate_offers_renepay_examples(l1, l2, inv_l21, inv_l34):
    """Covers all offers and renepay related examples"""
    try:
        logger.info('Offers and Renepay Start...')

        # Offers & Offers Lists
        offer_l21 = update_example(node=l2, method='offer', params={'amount': '10000msat', 'description': 'Fish sale!'})
        offer_l22 = update_example(node=l2, method='offer', params={'amount': '1000sat', 'description': 'Coffee', 'quantity_max': 10})
        offer_l23 = l2.rpc.offer('2000sat', 'Offer to Disable')
        update_example(node=l1, method='fetchinvoice', params={'offer': offer_l21['bolt12'], 'payer_note': 'Thanks for the fish!'})
        update_example(node=l1, method='fetchinvoice', params={'offer': offer_l22['bolt12'], 'amount_msat': 2000000, 'quantity': 2})
        update_example(node=l2, method='disableoffer', params={'offer_id': offer_l23['offer_id']})
        update_example(node=l2, method='enableoffer', params={'offer_id': offer_l23['offer_id']})

        # Invoice Requests
        inv_req_l1_l22 = update_example(node=l2, method='invoicerequest', params={'amount': '10000sat', 'description': 'Requesting for invoice', 'issuer': 'clightning store'})
        update_example(node=l2, method='disableinvoicerequest', params={'invreq_id': inv_req_l1_l22['invreq_id']})

        # Renepay
        update_example(node=l1, method='renepay', params={'invstring': inv_l21['bolt11'], 'amount_msat': 400000})
        update_example(node=l2, method='renepay', params={'invstring': inv_l34['bolt11']})
        update_example(node=l1, method='renepaystatus', params={'invstring': inv_l21['bolt11']})
        logger.info('Offers and Renepay Done!')
        return offer_l23, inv_req_l1_l22
    except Exception as e:
        logger.error(f'Error in generating offers or renepay examples: {e}')
        raise


def generate_askrene_examples(l1, l2, l3, c12, c23_2):
    """Generates askrene related examples"""
    try:
        logger.info('Askrene Start...')

        def direction(src, dst):
            if src < dst:
                return 0
            return 1

        direction12 = direction(l1.info['id'], l2.info['id'])
        direction23 = direction(l2.info['id'], l3.info['id'])
        scid12dir = f'{c12}/{direction12}'
        scid23dir = f'{c23_2}/{direction23}'
        update_example(node=l2, method='askrene-create-layer', params={'layer': 'test_layers'})
        update_example(node=l2, method='askrene-disable-node', params={'layer': 'test_layers', 'node': l1.info['id']})
        update_example(node=l2, method='askrene-update-channel', params=['test_layers', '0x0x1/0'])
        update_example(node=l2, method='askrene-create-channel', params={'layer': 'test_layers', 'source': l3.info['id'], 'destination': l1.info['id'], 'short_channel_id': '0x0x1', 'capacity_msat': '1000000sat'})
        update_example(node=l2, method='askrene-update-channel', params={'layer': 'test_layers', 'short_channel_id_dir': '0x0x1/0', 'htlc_minimum_msat': 100, 'htlc_maximum_msat': 900000000, 'fee_base_msat': 1, 'fee_proportional_millionths': 2, 'cltv_expiry_delta': 18})
        update_example(node=l2, method='askrene-inform-channel', params={'layer': 'test_layers', 'short_channel_id_dir': '0x0x1/1', 'amount_msat': 100000, 'inform': 'unconstrained'})
        update_example(node=l2, method='askrene-channel-observation', params={'layer': 'test_layers', 'short_channel_id_dir': '0x0x1/1', 'amount_msat': 100000, 'result': 'accepted'})
        update_example(node=l2, method='askrene-bias-channel', params={'layer': 'test_layers', 'short_channel_id_dir': scid12dir, 'bias': 1})
        update_example(node=l2, method='askrene-bias-channel', params=['test_layers', scid12dir, -5, 'bigger bias'])
        update_example(node=l2, method='askrene-bias-node', params={'layer': 'test_layers', 'node': l3.info['id'], 'direction': 'out', 'bias': 1})
        update_example(node=l2, method='askrene-bias-node', params={'layer': 'test_layers', 'node': l3.info['id'], 'direction': 'out', 'bias': -5, 'description': 'This node is unreliable'})
        askrene_listlayers_res1 = update_example(node=l2, method='askrene-listlayers', params=['test_layers'])
        update_example(node=l2, method='askrene-listlayers', params={})
        ts1 = only_one(only_one(askrene_listlayers_res1['layers'])['constraints'])['timestamp']
        update_example(node=l2, method='askrene-age', params={'layer': 'test_layers', 'cutoff': ts1 + 1})
        update_example(node=l2, method='askrene-remove-channel-update', params={'layer': 'test_layers', 'short_channel_id_dir': '0x0x1/0'})
        update_example(node=l2, method='askrene-constrain-channel', params={'layer': 'test_layers', 'short_channel_id_dir': '0x0x1/1', 'amount_msat': 100000, 'upper': False})
        update_example(node=l2, method='askrene-remove-layer', params={'layer': 'test_layers'})
        update_example(node=l1, method='getroutes', params={'source': l1.info['id'], 'destination': l3.info['id'], 'amount_msat': 1250000, 'layers': [], 'maxfee_msat': 125000, 'final_cltv': 0})
        update_example(node=l1, method='askrene-reserve', params={'path': [{'short_channel_id_dir': scid12dir, 'amount_msat': 1250_000}, {'short_channel_id_dir': scid23dir, 'amount_msat': 1250_001}]})
        update_example(node=l1, method='askrene-reserve', params={'path': [{'short_channel_id_dir': scid12dir, 'amount_msat': 1250_000_000_000}, {'short_channel_id_dir': scid23dir, 'amount_msat': 1250_000_000_000}]})
        time.sleep(2)
        askrene_listreservations_res1 = l1.rpc.askrene_listreservations()
        update_example(node=l1, method='askrene-listreservations', params={}, response=askrene_listreservations_res1)
        update_example(node=l1, method='askrene-unreserve', params={'path': [{'short_channel_id_dir': scid12dir, 'amount_msat': 1250_000}, {'short_channel_id_dir': scid23dir, 'amount_msat': 1250_001}]})
        update_example(node=l1, method='askrene-unreserve', params={'path': [{'short_channel_id_dir': scid12dir, 'amount_msat': 1250_000_000_000}, {'short_channel_id_dir': scid23dir, 'amount_msat': 1250_000_000_000}]})
        logger.info('Askrene Done!')
    except Exception as e:
        logger.error(f'Error in generating askrene examples: {e}')
        raise


def generate_wait_examples(l1, l2, bitcoind, executor):
    """Generates wait examples"""
    try:
        logger.info('Wait Start...')
        inv1 = l2.rpc.invoice(1000, 'inv1', 'inv1')
        inv2 = l2.rpc.invoice(2000, 'inv2', 'inv2')
        inv3 = l2.rpc.invoice(3000, 'inv3', 'inv3')
        inv4 = l2.rpc.invoice(4000, 'inv4', 'inv4')
        inv5 = l2.rpc.invoice(5000, 'inv5', 'inv5')
        # Wait invoice
        wi3 = executor.submit(l2.rpc.waitinvoice, 'inv3')
        time.sleep(1)
        l1.rpc.pay(inv2['bolt11'])
        time.sleep(1)
        wi2res = executor.submit(l2.rpc.waitinvoice, 'inv2').result(timeout=5)
        update_example(node=l2, method='waitinvoice', params={'label': 'inv2'}, response=wi2res)

        l1.rpc.pay(inv3['bolt11'])
        wi3res = wi3.result(timeout=5)
        update_example(node=l2, method='waitinvoice', params=['inv3'], response=wi3res)

        # Wait any invoice
        wai = executor.submit(l2.rpc.waitanyinvoice)
        time.sleep(1)
        l1.rpc.pay(inv5['bolt11'])
        l1.rpc.pay(inv4['bolt11'])
        waires = wai.result(timeout=5)
        update_example(node=l2, method='waitanyinvoice', params={}, response=waires)
        pay_index = waires['pay_index']
        wai_pay_index_res = executor.submit(l2.rpc.waitanyinvoice, pay_index, 0).result(timeout=5)
        update_example(node=l2, method='waitanyinvoice', params={'lastpay_index': pay_index, 'timeout': 0}, response=wai_pay_index_res)

        # Wait with subsystem examples
        update_example(node=l2, method='wait', params={'subsystem': 'invoices', 'indexname': 'created', 'nextvalue': 0})

        wspres_l1 = l1.rpc.wait(subsystem='sendpays', indexname='created', nextvalue=0)
        nextvalue = int(wspres_l1['created']) + 1
        wsp_created_l1 = executor.submit(l1.rpc.call, 'wait', {'subsystem': 'sendpays', 'indexname': 'created', 'nextvalue': nextvalue})
        wsp_updated_l1 = executor.submit(l1.rpc.call, 'wait', {'subsystem': 'sendpays', 'indexname': 'updated', 'nextvalue': nextvalue})
        time.sleep(1)
        routestep = {
            'amount_msat': 1000,
            'id': l2.info['id'],
            'delay': 5,
            'channel': first_scid(l1, l2)
        }
        l1.rpc.sendpay([routestep], inv1['payment_hash'], payment_secret=inv1['payment_secret'])
        wspc_res = wsp_created_l1.result(5)
        wspu_res = wsp_updated_l1.result(5)
        update_example(node=l1, method='wait', params={'subsystem': 'sendpays', 'indexname': 'created', 'nextvalue': nextvalue}, response=wspc_res)
        update_example(node=l1, method='wait', params=['sendpays', 'updated', nextvalue], response=wspu_res)

        # Wait blockheight
        curr_blockheight = l2.rpc.getinfo()['blockheight']
        if curr_blockheight < 130:
            bitcoind.generate_block(130 - curr_blockheight)
            sync_blockheight(bitcoind, [l2])
        update_example(node=l2, method='waitblockheight', params={'blockheight': 126}, description=[f'This will return immediately since the current blockheight exceeds the requested waitblockheight.'])
        wbh = executor.submit(l2.rpc.waitblockheight, curr_blockheight + 1, 600)
        bitcoind.generate_block(1)
        sync_blockheight(bitcoind, [l2])
        wbhres = wbh.result(5)
        update_example(node=l2, method='waitblockheight', params={'blockheight': curr_blockheight + 1, 'timeout': 600}, response=wbhres, description=[f'This will return after the next block is mined because requested waitblockheight is one block higher than the current blockheight.'])
        logger.info('Wait Done!')
    except Exception as e:
        logger.error(f'Error in generating wait examples: {e}')
        raise


def generate_utils_examples(l1, l2, l3, l4, l5, l6, c23_2, c34_2, inv_l11, inv_l22, rune_l21, bitcoind, executor):
    """Generates other utilities examples"""
    try:
        logger.info('General Utils Start...')
        update_example(node=l2, method='batching', params={'enable': True})
        update_example(node=l2, method='ping', params={'id': l1.info['id'], 'len': 128, 'pongbytes': 128})
        update_example(node=l2, method='ping', params={'id': l3.info['id'], 'len': 1000, 'pongbytes': 65535})
        update_example(node=l2, method='help', params={'command': 'pay'})
        update_example(node=l2, method='help', params={'command': 'dev'})
        update_example(node=l2, method='setconfig', params=['autoclean-expiredinvoices-age', 300])
        update_example(node=l2, method='setconfig', params={'config': 'min-capacity-sat', 'val': 500000})
        update_example(node=l2, method='addgossip', params={'message': '010078c3314666731e339c0b8434f7824797a084ed7ca3655991a672da068e2c44cb53b57b53a296c133bc879109a8931dc31e6913a4bda3d58559b99b95663e6d52775579447ef5526300e1bb89bc6af8557aa1c3810a91814eafad6d103f43182e17b16644cb38c1d58a8edd094303959a9f1f9d42ff6c32a21f9c118531f512c8679cabaccc6e39dbd95a4dac90e75a258893c3aa3f733d1b8890174d5ddea8003cadffe557773c54d2c07ca1d535c4bf85885f879ae466c16a516e8ffcfec1740e3f5c98ca9ce13f452e867befef5517f306ed6aa5119b79059bcc6f68f329986b665d16de7bc7df64e3537504c91eeabe0e59d3a2b68e4216ead2b0f6e3ef7c000006226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f0000670000010000022d223620a359a47ff7f7ac447c85c46c923da53389221a0054c11c1e3ca31d590266e4598d1d3c415f572a8488830b60f7e744ed9235eb0b1ba93283b315c0351802e3bd38009866c9da8ec4aa99cc4ea9c6c0dd46df15c61ef0ce1f271291714e5702324266de8403b3ab157a09f1f784d587af61831c998c151bcc21bb74c2b2314b'})
        update_example(node=l2, method='addgossip', params={'message': '0102420526c8eb62ec6999bbee5f1de4841cab734374ec642b7deeb0259e76220bf82e97a241c907d5ff52019655f7f9a614c285bb35690f3a1a2b928d7b2349a79e06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f000067000001000065b32a0e010100060000000000000000000000010000000a000000003b023380'})
        update_example(node=l2, method='deprecations', params={'enable': True})
        update_example(node=l2, method='deprecations', params={'enable': False})
        getlog_res1 = l2.rpc.getlog(level='unusual')
        getlog_res1['log'] = getlog_res1['log'][0:5]
        update_example(node=l2, method='getlog', params={'level': 'unusual'}, response=getlog_res1)
        update_example(node=l2, method='notifications', params={'enable': True})
        update_example(node=l2, method='notifications', params={'enable': False})
        update_example(node=l2, method='check', params={'command_to_check': 'sendpay', 'route': [{'amount_msat': 1011, 'id': l3.info['id'], 'delay': 20, 'channel': c23_2}, {'amount_msat': 1000, 'id': l4.info['id'], 'delay': 10, 'channel': c34_2}], 'payment_hash': '0000000000000000000000000000000000000000000000000000000000000000'})
        update_example(node=l2, method='check', params={'command_to_check': 'dev', 'subcommand': 'slowcmd', 'msec': 1000})
        update_example(node=l6, method='check', params={'command_to_check': 'recover', 'hsmsecret': '6c696768746e696e672d31000000000000000000000000000000000000000000'})
        update_example(node=l2, method='plugin', params={'subcommand': 'start', 'plugin': os.path.join(CWD, 'tests/plugins/allow_even_msgs.py')})
        update_example(node=l2, method='plugin', params={'subcommand': 'stop', 'plugin': os.path.join(CWD, 'tests/plugins/allow_even_msgs.py')})
        update_example(node=l2, method='plugin', params=['list'])
        update_example(node=l2, method='sendcustommsg', params={'node_id': l3.info['id'], 'msg': '77770012'})

        # Wallet Utils
        address_l21 = update_example(node=l2, method='newaddr', params={})
        address_l22 = update_example(node=l2, method='newaddr', params={'addresstype': 'p2tr'})
        withdraw_l21 = update_example(node=l2, method='withdraw', params={'destination': address_l21['bech32'], 'satoshi': 555555})

        bitcoind.generate_block(4, wait_for_mempool=[withdraw_l21['txid']])
        sync_blockheight(bitcoind, [l2])

        funds_l2 = l2.rpc.listfunds()
        utxos = [f"{funds_l2['outputs'][2]['txid']}:{funds_l2['outputs'][2]['output']}"]
        withdraw_l22 = update_example(node=l2, method='withdraw', params={'destination': address_l22['p2tr'], 'satoshi': 'all', 'feerate': '20000perkb', 'minconf': 0, 'utxos': utxos})
        bitcoind.generate_block(4, wait_for_mempool=[withdraw_l22['txid']])
        sync_blockheight(bitcoind, [l2])
        multiwithdraw_l21 = update_example(node=l2, method='multiwithdraw', params={'outputs': [{l1.rpc.newaddr()['bech32']: '2222000msat'}, {l1.rpc.newaddr()['bech32']: '3333000msat'}], 'utxos': pinned_utxos(l2)})
        # Mine the first multiwithdraw tx immediately, per-tx, or a batched
        # wait_for_mempool=1 check mines them together and later calls hang.
        bitcoind.generate_block(1, wait_for_mempool=[multiwithdraw_l21['txid']])
        sync_blockheight(bitcoind, [l2])
        multiwithdraw_l22 = update_example(node=l2, method='multiwithdraw', params={'outputs': [{l1.rpc.newaddr('p2tr')['p2tr']: 1000}, {l1.rpc.newaddr()['bech32']: 1000}, {l2.rpc.newaddr()['bech32']: 1000}, {l3.rpc.newaddr()['bech32']: 1000}, {l3.rpc.newaddr()['bech32']: 1000}, {l4.rpc.newaddr('p2tr')['p2tr']: 1000}, {l1.rpc.newaddr()['bech32']: 1000}], 'utxos': pinned_utxos(l2)})
        bitcoind.generate_block(1, wait_for_mempool=[multiwithdraw_l22['txid']])
        sync_blockheight(bitcoind, [l2])
        l2.rpc.connect(l4.info['id'], 'localhost', l4.port)
        l2.rpc.connect(l5.info['id'], 'localhost', l5.port)
        update_example(node=l2, method='disconnect', params={'id': l4.info['id'], 'force': False})
        update_example(node=l2, method='disconnect', params={'id': l5.info['id'], 'force': True})
        update_example(node=l2, method='parsefeerate', params=['unilateral_close'])
        update_example(node=l2, method='parsefeerate', params=['9999perkw'])
        update_example(node=l2, method='parsefeerate', params=[10000])
        update_example(node=l2, method='parsefeerate', params=['urgent'])
        update_example(node=l2, method='feerates', params={'style': 'perkw'})
        update_example(node=l2, method='feerates', params={'style': 'perkb'})
        message_1 = 'this is a test!'
        message_2 = 'message for you'
        signed_message = update_example(node=l2, method='signmessage', params={'message': message_1})
        update_example(node=l2, method='signmessage', params={'message': message_2})
        zbase = l2.rpc.signmessage(message_2)['zbase']
        update_example(node=l1, method='checkmessage', params={'message': message_2, 'zbase': zbase, 'pubkey': l2.info['id']})
        update_example(node=l1, method='checkmessage', params={'message': message_1, 'zbase': signed_message['zbase']})
        addr = l2.rpc.newaddr('bech32')['bech32']
        update_example(node=l2, method='signmessagewithkey', params={'message': 'signing this message with key', 'address': addr})
        update_example(node=l2, method='decode', params=[rune_l21['rune']])
        update_example(node=l2, method='decode', params=[inv_l22['bolt11']])
        inv_req = l4.rpc.offer(amount='any', description='Payment requires proof')
        l3.rpc.sendamount(invstring=inv_req['bolt12'], amount_msat='1000sat')
        res_inv_req = l3.rpc.createproof(invstring=inv_req['bolt12'])
        update_example(node=l3, method='createproof', params={'invstring': inv_req['bolt12']}, response=res_inv_req)

        offer_rec = update_example(node=l4, method='offer', params={'amount': '1000sat', 'description': 'Recurring subscription', 'recurrence': '1minutes'})
        rec_inv_l3 = l3.rpc.fetchinvoice(offer=offer_rec['bolt12'], recurrence_counter=0, recurrence_label='subscription l3')
        l3.rpc.pay(rec_inv_l3['invoice'], label='subscription l3')
        update_example(node=l3, method='cancelrecurringinvoice', params={'offer': offer_rec['bolt12'], 'recurrence_counter': 1, 'recurrence_label': 'subscription l3', 'payer_note': 'Cancelling subscription'})

        # We need a real onion message: a node that cannot forward one dumps it
        # (plus its path_key) into an onionmessage_forward_fail notification,
        # saved by --dev-save-plugin-io.  So disconnect l2 from l3, let l1's
        # fetchinvoice stall at l2, then reconnect and inject it.
        offer_l3 = l3.rpc.offer(amount='2000sat', description='Onion message offer')
        l2.rpc.disconnect(l3.info['id'], force=True)
        fetch_l1 = executor.submit(l1.rpc.fetchinvoice, offer_l3['bolt12'])
        iodir = os.path.join(l2.daemon.lightning_dir, 'plugin-io')
        prefix = 'notification_out-onionmessage_forward_fail-'
        wait_for(lambda: any(f.startswith(prefix) for f in os.listdir(iodir)))
        with open(os.path.join(iodir, next(f for f in os.listdir(iodir) if f.startswith(prefix))), 'r', encoding='utf-8') as f:
            fwd_fail = json.load(f)['params']['onionmessage_forward_fail']
        l2.rpc.connect(fwd_fail['next_node_id'], 'localhost', l3.port)
        update_example(node=l2, method='injectonionmessage', params={'path_key': fwd_fail['path_key'], 'message': fwd_fail['incoming']})
        fetch_l1.result(timeout=10)
        wait_for(lambda: all(c['peer_connected'] for c in l2.rpc.listpeerchannels(l3.info['id'])['channels']))

        # PSBT
        amount1 = 1000000
        amount2 = 3333333
        psbtoutput_res1 = update_example(node=l1, method='addpsbtoutput', params={'satoshi': amount1, 'locktime': 111}, description=[f'Here is a command to make a PSBT with a {amount1:,} sat output that leads to the on-chain wallet:'])
        update_example(node=l1, method='setpsbtversion', params={'psbt': psbtoutput_res1['psbt'], 'version': 0})
        psbtoutput_res2 = l1.rpc.addpsbtoutput(amount2, psbtoutput_res1['psbt'])
        update_example(node=l1, method='addpsbtoutput', params=[amount2, psbtoutput_res2['psbt']], response=psbtoutput_res2)
        dest = l1.rpc.newaddr('p2tr')['p2tr']
        update_example(node=l1, method='addpsbtoutput', params={'satoshi': amount2, 'initialpsbt': psbtoutput_res2['psbt'], 'destination': dest})
        l1.rpc.addpsbtoutput(amount2, psbtoutput_res2['psbt'], None, dest)
        update_example(node=l1, method='setpsbtversion', params=[psbtoutput_res2['psbt'], 2])

        out_total = Millisatoshi(600000 * 1000)
        # fundpsbt has no 'utxos' param and picks coins non-deterministically.
        # utxopsbt takes an explicit list, so pin the full sorted UTXO set instead.
        funding = l1.rpc.utxopsbt(satoshi=out_total, feerate=7500, startweight=42, utxos=pinned_utxos(l1), reservedok=True)
        psbt = bitcoind.rpc.decodepsbt(funding['psbt'])
        saved_input = psbt['tx']['vin'][0]
        l1.rpc.unreserveinputs(funding['psbt'])
        psbt = bitcoind.rpc.createpsbt([{'txid': saved_input['txid'],
                                        'vout': saved_input['vout']}], [])
        out_1_ms = Millisatoshi(funding['excess_msat'])
        output_psbt = bitcoind.rpc.createpsbt([], [{'bcrt1qeyyk6sl5pr49ycpqyckvmttus5ttj25pd0zpvg': float((out_total + out_1_ms).to_btc())}])
        fullpsbt = bitcoind.rpc.joinpsbts([funding['psbt'], output_psbt])
        l1.rpc.reserveinputs(fullpsbt)
        signed_psbt = l1.rpc.signpsbt(fullpsbt)['signed_psbt']
        sendpsbt_l1 = update_example(node=l1, method='sendpsbt', params={'psbt': signed_psbt})
        # Mine the sendpsbt tx into its own block; the two multiwithdraw txs above
        # are already mined individually, so only this one is in the mempool.
        bitcoind.generate_block(1, wait_for_mempool=[sendpsbt_l1['txid']])
        sync_blockheight(bitcoind, [l1, l2, l3, l4])

        # SQL
        update_example(node=l1, method='sql', params={'query': 'SELECT id FROM peers'}, description=['A simple peers selection query:'])
        update_example(node=l1, method='sql', params=[f"SELECT label, description, status FROM invoices WHERE label='label inv_l12'"], description=["A statement containing `=` needs `-o` in shell:"])
        sql_res3 = l1.rpc.sql(f"SELECT nodeid FROM nodes WHERE nodeid != x'{l3.info['id']}'")
        update_example(node=l1, method='sql', params=[f"SELECT nodeid FROM nodes WHERE nodeid != x'{l3.info['id']}'"], description=['If you want to get specific nodeid values from the nodes table:'], response=sql_res3)
        sql_res4 = l1.rpc.sql(f"SELECT nodeid FROM nodes WHERE nodeid IN (x'{l1.info['id']}', x'{l3.info['id']}')")
        update_example(node=l1, method='sql', params=[f"SELECT nodeid FROM nodes WHERE nodeid IN (x'{l1.info['id']}', x'{l3.info['id']}')"], description=["If you want to compare a BLOB column, `x'hex'` or `X'hex'` are needed:"], response=sql_res4)
        update_example(node=l1, method='sql', params=['SELECT peer_id, to_us_msat, total_msat, peerchannels_status.status FROM peerchannels INNER JOIN peerchannels_status ON peerchannels_status.row = peerchannels.rowid'], description=['Related tables are usually referenced by JOIN:'])
        update_example(node=l2, method='sql', params=['SELECT COUNT(*) FROM forwards'], description=["Simple function usage, in this case COUNT. Strings inside arrays need \", and ' to protect them from the shell:"])
        update_example(node=l1, method='sql', params=['SELECT * from peerchannels_features'])
        getlog_res1['log']
        logger.info('General Utils Done!')
        return address_l22
    except Exception as e:
        logger.error(f'Error in generating utils examples: {e}')
        raise


def generate_splice_examples(node_factory, bitcoind, regenerate_blockchain):
    """Generates splice related examples"""
    try:
        logger.info('Splice Start...')
        # Basic setup for l7->l8
        options = [
            {
                'experimental-splicing': None,
                'allow-deprecated-apis': True,
                'allow_bad_gossip': True,
                'broken_log': '.*',
                'dev-bitcoind-poll': 3,
                'no_entropy': True,
                'base_port': BASE_PORTNUM,
            }.copy()
            for i in range(2)
        ]
        l7, l8 = node_factory.get_nodes(2, opts=options)
        l7.fundwallet(FUND_WALLET_AMOUNT_SAT)
        l7.rpc.connect(l8.info['id'], 'localhost', l8.port)
        c78, c78res = l7.fundchannel(l8, FUND_CHANNEL_AMOUNT_SAT)
        mine_funding_to_announce(bitcoind, [l7, l8])
        l7.wait_channel_active(c78)
        chan_id_78 = l7.get_channel_id(l8)
        # Splice
        funds_result_1 = l7.rpc.fundpsbt('109000sat', 'slow', 166, excess_as_change=True)
        spinit_res1 = update_example(node=l7, method='splice_init', params={'channel_id': chan_id_78, 'relative_amount': 100000, 'initialpsbt': funds_result_1['psbt']})
        spupdate1_res1 = l7.rpc.splice_update(chan_id_78, spinit_res1['psbt'])
        assert(spupdate1_res1['commitments_secured'] is False)
        spupdate2_res1 = update_example(node=l7, method='splice_update', params={'channel_id': chan_id_78, 'psbt': spupdate1_res1['psbt']})
        assert(spupdate2_res1['commitments_secured'] is True)
        signpsbt_res1 = l7.rpc.signpsbt(spupdate2_res1['psbt'])
        update_example(node=l7, method='splice_signed', params={'channel_id': chan_id_78, 'psbt': signpsbt_res1['signed_psbt']})

        bitcoind.generate_block(1, wait_for_mempool=1)
        sync_blockheight(bitcoind, [l7])
        l7.daemon.wait_for_log(' to CHANNELD_NORMAL')
        time.sleep(1)

        # Splice out
        funds_result_2 = l7.rpc.addpsbtoutput(100000)

        # Pay with fee by subtracting 10000 from channel balance
        spinit_res2 = update_example(node=l7, method='splice_init', params=[chan_id_78, -110000, funds_result_2['psbt']])
        spupdate1_res2 = l7.rpc.splice_update(chan_id_78, spinit_res2['psbt'])
        assert(spupdate1_res2['commitments_secured'] is False)
        spupdate2_res2 = update_example(node=l7, method='splice_update', params=[chan_id_78, spupdate1_res2['psbt']])
        assert(spupdate2_res2['commitments_secured'] is True)
        update_example(node=l7, method='splice_signed', params={'channel_id': chan_id_78, 'psbt': spupdate2_res2['psbt']})
        bitcoind.generate_block(1, wait_for_mempool=1)
        sync_blockheight(bitcoind, [l7, l8])
        update_example(node=l7, method='stop', params={})
        update_example(node=l8, method='graceful', params={})
        logger.info('Splice Done!')
    except Exception as e:
        logger.error(f'Error in generating splicing examples: {e}')
        raise


def generate_splicein_spliceout_examples(node_factory, bitcoind):
    """Generates splicein/spliceout examples."""
    try:
        logger.info('Splicein/Spliceout Start...')
        options = [
            {
                'experimental-splicing': None,
                'allow-deprecated-apis': True,
                'allow_bad_gossip': True,
                'broken_log': '.*',
                'dev-bitcoind-poll': 3,
                'no_entropy': True,
                'base_port': BASE_PORTNUM,
            }.copy()
            for i in range(2)
        ]
        l14, l15 = node_factory.get_nodes(2, opts=options)
        l14.fundwallet(FUND_WALLET_AMOUNT_SAT)
        l14.rpc.connect(l15.info['id'], 'localhost', l15.port)
        c1415, _ = l14.fundchannel(l15, FUND_CHANNEL_AMOUNT_SAT)
        mine_funding_to_announce(bitcoind, [l14, l15])
        l14.wait_channel_active(c1415)
        chan_id_1415 = l14.get_channel_id(l15)
        l14.daemon.wait_for_log(' to CHANNELD_NORMAL')

        update_example(node=l14, method='splicein', params={'channel': chan_id_1415, 'amount': '5000'})
        bitcoind.generate_block(1, wait_for_mempool=1)
        sync_blockheight(bitcoind, [l14, l15])
        l14.daemon.wait_for_log(' to CHANNELD_NORMAL')

        update_example(node=l14, method='spliceout', params={'channel': chan_id_1415, 'amount': '5000'})
        bitcoind.generate_block(6, wait_for_mempool=1)
        sync_blockheight(bitcoind, [l14, l15])
        logger.info('Splicein/Spliceout Done!')
    except Exception as e:
        logger.error(f'Error in generating splicein/spliceout examples: {e}')
        raise


def generate_channels_examples(node_factory, bitcoind, l1, l3, l4, l5, regenerate_blockchain):
    """Generates fundchannel and openchannel related examples"""
    try:
        logger.info('Channels Start...')
        # Basic setup for l9->l10 for fundchannel examples
        options = [
            {
                'may_reconnect': True,
                'dev-no-reconnect': None,
                'allow-deprecated-apis': True,
                'allow_bad_gossip': True,
                'broken_log': '.*',
                'dev-bitcoind-poll': 3,
                'no_entropy': True,
                'base_port': BASE_PORTNUM,
            }.copy()
            for i in range(2)
        ]
        l9, l10 = node_factory.get_nodes(2, opts=options)

        amount = 2 ** 24
        l9.fundwallet(amount + 10000000)
        wait_for(lambda: len(l9.rpc.listfunds()["outputs"]) != 0)
        l9.rpc.connect(l10.info['id'], 'localhost', l10.port)
        # Pin UTXOs for deterministic txprepare behavior
        outputs_l9 = sorted(l9.rpc.listfunds()['outputs'], key=lambda o: o['amount_msat'], reverse=True)
        utxos_l9 = [f"{o['txid']}:{o['output']}" for o in outputs_l9]

        fund_start_res1 = update_example(node=l9, method='fundchannel_start', params=[l10.info['id'], amount])
        outputs_1 = [{fund_start_res1['funding_address']: amount}]
        [{'bcrt1p00' + ('02' * 28): amount}]
        tx_prep_1 = update_example(node=l9, method='txprepare', params={'outputs': outputs_1, 'utxos': utxos_l9})
        update_example(node=l9, method='fundchannel_cancel', params=[l10.info['id']])
        update_example(node=l9, method='txdiscard', params=[tx_prep_1['txid']])
        fund_start_res2 = update_example(node=l9, method='fundchannel_start', params={'id': l10.info['id'], 'amount': amount})
        outputs_2 = [{fund_start_res2['funding_address']: amount}]
        [{'bcrt1p00' + ('03' * 28): amount}]
        tx_prep_2 = update_example(node=l9, method='txprepare', params={'outputs': outputs_2, 'utxos': utxos_l9})
        update_example(node=l9, method='fundchannel_complete', params=[l10.info['id'], tx_prep_2['psbt']])
        update_example(node=l9, method='txsend', params=[tx_prep_2['txid']])
        l9.rpc.close(l10.info['id'])

        bitcoind.generate_block(1, wait_for_mempool=1)
        sync_blockheight(bitcoind, [l9, l10])

        amount = 1000000
        # Pin UTXOs for the second round of l9 fundchannel operations
        outputs_l9 = sorted(l9.rpc.listfunds()['outputs'], key=lambda o: o['amount_msat'], reverse=True)
        utxos_l9 = [f"{o['txid']}:{o['output']}" for o in outputs_l9]

        fund_start_res3 = l9.rpc.fundchannel_start(l10.info['id'], amount)
        tx_prep_3 = l9.rpc.txprepare([{fund_start_res3['funding_address']: amount}], utxos=utxos_l9)
        update_example(node=l9, method='fundchannel_cancel', params={'id': l10.info['id']})
        update_example(node=l9, method='txdiscard', params={'txid': tx_prep_3['txid']})
        funding_addr = l9.rpc.fundchannel_start(l10.info['id'], amount)['funding_address']
        tx_prep_4 = l9.rpc.txprepare([{funding_addr: amount}], utxos=utxos_l9)
        update_example(node=l9, method='fundchannel_complete', params={'id': l10.info['id'], 'psbt': tx_prep_4['psbt']})
        update_example(node=l9, method='txsend', params={'txid': tx_prep_4['txid']})
        l9.rpc.close(l10.info['id'])
        l9.rpc.stop()
        l10.rpc.stop()

        # Basic setup for l11->l12 for openchannel examples
        options = [
            {
                'experimental-dual-fund': None,
                'may_reconnect': True,
                'dev-no-reconnect': None,
                'allow_warning': True,
                'allow-deprecated-apis': True,
                'allow_bad_gossip': True,
                'broken_log': '.*',
                'dev-bitcoind-poll': 3,
                'no_entropy': True,
                'base_port': BASE_PORTNUM,
            }.copy()
            for i in range(2)
        ]
        l11, l12 = node_factory.get_nodes(2, opts=options)

        l11.fundwallet(FUND_WALLET_AMOUNT_SAT)
        l11.rpc.connect(l12.info['id'], 'localhost', l12.port)
        c1112res = l11.rpc.fundchannel(l12.info['id'], FUND_CHANNEL_AMOUNT_SAT)
        chan_id = c1112res['channel_id']
        vins = bitcoind.rpc.decoderawtransaction(c1112res['tx'])['vin']
        assert(only_one(vins))
        prev_utxos = ["{}:{}".format(vins[0]['txid'], vins[0]['vout'])]

        l1.daemon.wait_for_log(' to DUALOPEND_AWAITING_LOCKIN')
        chan = only_one(l11.rpc.listpeerchannels(l12.info['id'])['channels'])
        rate = int(chan['feerate']['perkw'])
        next_feerate = '{}perkw'.format(rate * 4)

        # Initiate an RBF
        startweight = 42 + 172
        initpsbt_1 = update_example(node=l11, method='utxopsbt', params=[FUND_CHANNEL_AMOUNT_SAT, next_feerate, startweight, prev_utxos, None, True, None, None, True])
        update_example(node=l11, method='openchannel_bump', params=[chan_id, FUND_CHANNEL_AMOUNT_SAT, initpsbt_1['psbt'], next_feerate])

        update_example(node=l11, method='openchannel_abort', params={'channel_id': chan_id})
        openchannelbump_res2 = update_example(node=l11, method='openchannel_bump', params={'channel_id': chan_id, 'amount': FUND_CHANNEL_AMOUNT_SAT, 'initialpsbt': initpsbt_1['psbt'], 'funding_feerate': next_feerate})
        openchannelupdate_res1 = update_example(node=l11, method='openchannel_update', params={'channel_id': chan_id, 'psbt': openchannelbump_res2['psbt']})
        signed_psbt_1 = update_example(node=l11, method='signpsbt', params={'psbt': openchannelupdate_res1['psbt']})
        update_example(node=l11, method='openchannel_signed', params={'channel_id': chan_id, 'signed_psbt': signed_psbt_1['signed_psbt']})

        # 5x the feerate to beat the min-relay fee
        chan = only_one(l11.rpc.listpeerchannels(l12.info['id'])['channels'])
        rate = int(chan['feerate']['perkw'])
        next_feerate = '{}perkw'.format(rate * 5)

        # Another RBF with double the channel amount
        startweight = 42 + 172
        initpsbt_2 = update_example(node=l11, method='utxopsbt', params={'satoshi': FUND_CHANNEL_AMOUNT_SAT * 2, 'feerate': next_feerate, 'startweight': startweight, 'utxos': prev_utxos, 'reservedok': True, 'excess_as_change': True})
        openchannelbump_res3 = update_example(node=l11, method='openchannel_bump', params=[chan_id, FUND_CHANNEL_AMOUNT_SAT * 2, initpsbt_2['psbt'], next_feerate])
        openchannelupdate_res2 = update_example(node=l11, method='openchannel_update', params=[chan_id, openchannelbump_res3['psbt']])
        signed_psbt_2 = update_example(node=l11, method='signpsbt', params=[openchannelupdate_res2['psbt']])
        psbt2_txid = update_example(node=l11, method='openchannel_signed', params=[chan_id, signed_psbt_2['signed_psbt']])['txid']

        bitcoind.generate_block(1, wait_for_mempool=psbt2_txid)
        sync_blockheight(bitcoind, [l11, l12])
        # FIXME: l11 doesn't remove initial transaction when it RBFs
        l11.daemon.wait_for_log(' to CHANNELD_NORMAL')

        # Fundpsbt, channelopen init, abort, unreserve
        psbt_init_res1 = update_example(node=l11, method='fundpsbt', params={'satoshi': FUND_CHANNEL_AMOUNT_SAT, 'feerate': '253perkw', 'startweight': 250, 'reserve': 0})
        openchannelinit_res1 = update_example(node=l11, method='openchannel_init', params={'id': l12.info['id'], 'amount': FUND_CHANNEL_AMOUNT_SAT, 'initialpsbt': psbt_init_res1['psbt']})
        l11.rpc.openchannel_abort(openchannelinit_res1['channel_id'])
        update_example(node=l11, method='unreserveinputs', params={'psbt': psbt_init_res1['psbt'], 'reserve': 200})

        psbt_init_res2 = update_example(node=l11, method='fundpsbt', params={'satoshi': FUND_CHANNEL_AMOUNT_SAT // 2, 'feerate': 'urgent', 'startweight': 166, 'reserve': 0, 'excess_as_change': True, 'min_witness_weight': 110})
        openchannelinit_res2 = update_example(node=l11, method='openchannel_init', params=[l12.info['id'], FUND_CHANNEL_AMOUNT_SAT // 2, psbt_init_res2['psbt']])
        l11.rpc.openchannel_abort(openchannelinit_res2['channel_id'])
        update_example(node=l11, method='unreserveinputs', params=[psbt_init_res2['psbt']])

        # Reserveinputs
        outputs = l11.rpc.listfunds()['outputs']
        psbt_1 = bitcoind.rpc.createpsbt([{'txid': outputs[0]['txid'], 'vout': outputs[0]['output']}], [])
        update_example(node=l11, method='reserveinputs', params={'psbt': psbt_1})
        l11.rpc.unreserveinputs(psbt_1)
        psbt_2 = bitcoind.rpc.createpsbt([{'txid': outputs[1]['txid'], 'vout': outputs[1]['output']}], [])
        update_example(node=l11, method='reserveinputs', params={'psbt': psbt_2})
        l11.rpc.unreserveinputs(psbt_2)

        # Multifundchannel 1
        l3.rpc.connect(l5.info['id'], 'localhost', l5.port)
        l4.rpc.connect(l1.info['id'], 'localhost', l1.port)
        c35res = update_example(node=l3, method='fundchannel', params={'id': l5.info['id'], 'amount': FUND_CHANNEL_AMOUNT_SAT, 'announce': True})
        register_wallet_tx(l3, c35res.get('txid'))
        outputs = sorted(l4.rpc.listfunds()['outputs'], key=lambda o: o["amount_msat"], reverse=True)
        utxo = f"{outputs[0]['txid']}:{outputs[0]['output']}"
        c41res = update_example(node=l4, method='fundchannel',
                                params={'id': l1.info['id'], 'amount': 'all', 'feerate': 'normal', 'push_msat': 100000, 'utxos': [utxo]},
                                description=[f'This example shows how to to open new channel with peer 1 from one whole utxo (you can use **listfunds** command to get txid and vout):'])
        # close() returns once signed, but wallet history updates async, so wait
        # for the close txid to land before anything downstream reads it.
        close_c35 = l3.rpc.close(c35res['channel_id'])
        register_wallet_tx(l3, close_c35.get('txid'))
        l4.rpc.close(c41res['channel_id'])
        l3.rpc.disconnect(l5.info['id'], True)
        l4.rpc.disconnect(l1.info['id'], True)
        wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 4)

        # Multifundchannel 2
        l1.fundwallet(10**8)
        l1.rpc.connect(l3.info['id'], 'localhost', l3.port)
        l1.rpc.connect(l4.info['id'], 'localhost', l4.port)
        l1.rpc.connect(l5.info['id'], 'localhost', l5.port)
        destinations_1 = [
            {
                'id': f'{l3.info["id"]}@127.0.0.1:{l3.port}',
                'amount': '20000sat'
            },
            {
                'id': f'{l4.info["id"]}@127.0.0.1:{l4.port}',
                'amount': '0.0003btc'
            },
            {
                'id': f'{l5.info["id"]}@127.0.0.1:{l5.port}',
                'amount': 'all'
            }
        ]
        multifund_res1 = update_example(node=l1, method='multifundchannel', params={
            'destinations': destinations_1,
            'feerate': '10000perkw',
            'commitment_feerate': '2000perkw'
        }, description=[
            'This example opens three channels at once, with amounts 20,000 sats, 30,000 sats',
            'and the final channel using all remaining funds (actually, capped at 16,777,215 sats',
            'because large-channels is not enabled):'
        ])
        for channel in multifund_res1['channel_ids']:
            l1.rpc.close(channel['channel_id'])
        wait_for(lambda: len(bitcoind.rpc.getrawmempool()) == 4)
        l1.fundwallet(10**8)
        destinations_2 = [
            {
                'id': f'{l3.info["id"]}@127.0.0.1:{l3.port}',
                'amount': 50000
            },
            {
                'id': f'{l4.info["id"]}@127.0.0.1:{l4.port}',
                'amount': 50000
            },
            {
                'id': f'{l1.info["id"]}@127.0.0.1:{l1.port}',
                'amount': 50000
            }
        ]
        multifund_res2 = update_example(node=l1, method='multifundchannel', params={'destinations': destinations_2, 'minchannels': 1})
        # Close newly funded channels to bring the setup back to initial state
        for channel in multifund_res2['channel_ids']:
            l1.rpc.close(channel['channel_id'])
        l1.rpc.disconnect(l3.info['id'], True)
        l1.rpc.disconnect(l4.info['id'], True)
        l1.rpc.disconnect(l5.info['id'], True)
        bitcoind.generate_block(1, wait_for_mempool=2)
        sync_blockheight(bitcoind, [l1, l3, l4, l5])
        l11.rpc.stop()
        l12.rpc.stop()
        logger.info('Channels Done!')
    except Exception as e:
        logger.error(f'Error in generating fundchannel and openchannel examples: {e}')
        raise


def generate_autoclean_delete_examples(l1, l2, l3, l4, l5, c12, c23):
    """Records autoclean and delete examples"""
    try:
        logger.info('Auto-clean and Delete Start...')
        l2.rpc.close(l5.info['id'])
        update_example(node=l2, method='dev-forget-channel', params={'id': l5.info['id']}, description=[f'Forget a channel by peer pubkey when only one channel exists with the peer:'])

        # Create invoices for delpay and delinvoice examples
        inv_l35 = l3.rpc.invoice('50000sat', 'lbl_l35', 'l35 description')
        inv_l36 = l3.rpc.invoice('50000sat', 'lbl_l36', 'l36 description')
        inv_l37 = l3.rpc.invoice('50000sat', 'lbl_l37', 'l37 description')

        # For MPP payment from l1 to l4; will use for delpay groupdid and partid example
        inv_l41 = l4.rpc.invoice('5000sat', 'lbl_l41', 'l41 description')
        l2.rpc.connect(l4.info['id'], 'localhost', l4.port)
        c24, c24res = l2.fundchannel(l4, FUND_CHANNEL_AMOUNT_SAT)
        l2.rpc.pay(l4.rpc.invoice(500000000, 'lbl balance l2 to l4', 'description send some sats l2 to l4')['bolt11'])
        # Create two routes; l1->l2->l3->l4 and l1->l2->l4
        route_l1_l4 = l1.rpc.getroute(l4.info['id'], '4000sat', 1)['route']
        route_l1_l2_l4 = [{'amount_msat': '1000sat', 'id': l2.info['id'], 'delay': 5, 'channel': c12},
                          {'amount_msat': '1000sat', 'id': l4.info['id'], 'delay': 5, 'channel': c24}]
        l1.rpc.sendpay(route_l1_l4, inv_l41['payment_hash'], amount_msat='5000sat', groupid=1, partid=1, payment_secret=inv_l41['payment_secret'])
        l1.rpc.sendpay(route_l1_l2_l4, inv_l41['payment_hash'], amount_msat='5000sat', groupid=1, partid=2, payment_secret=inv_l41['payment_secret'])
        wait_for_htlcs_settled([l1, l2, l3, l4])
        # Close l2->l4 for initial state
        l2.rpc.close(l4.info['id'])
        l2.rpc.disconnect(l4.info['id'], True)

        # Reconnect, then force l2 to re-broadcast an enabled
        # channel_update (setchannel), and wait for l1 to see it as routable.
        l2.rpc.connect(l3.info['id'], 'localhost', l3.port)
        wait_for(lambda: all(c['peer_connected'] for c in l2.rpc.listpeerchannels(l3.info['id'])['channels']))
        wait_for(lambda: any(c['source'] == l2.info['id'] and c['active'] for c in l1.rpc.listchannels(destination=l3.info['id'])['channels']))

        # Delinvoice
        l1.rpc.pay(inv_l35['bolt11'])
        l1.rpc.pay(inv_l37['bolt11'])
        update_example(node=l3, method='delinvoice', params={'label': 'lbl_l36', 'status': 'unpaid'})

        # invoice already deleted, pay will fail; used for delpay failed example
        with pytest.raises(RpcError):
            l1.rpc.pay(inv_l36['bolt11'])

        listsendpays_l1 = l1.rpc.listsendpays()['payments']
        sendpay_g1_p1 = next((x for x in listsendpays_l1 if 'groupid' in x and x['groupid'] == 1 and 'partid' in x and x['partid'] == 2), None)
        update_example(node=l1, method='delpay', params={'payment_hash': listsendpays_l1[0]['payment_hash'], 'status': 'complete'})
        update_example(node=l1, method='delpay', params=[listsendpays_l1[-1]['payment_hash'], listsendpays_l1[-1]['status']])
        update_example(node=l1, method='delpay', params={'payment_hash': sendpay_g1_p1['payment_hash'], 'status': sendpay_g1_p1['status'], 'groupid': 1, 'partid': 2})
        update_example(node=l3, method='delinvoice', params={'label': 'lbl_l37', 'status': 'paid', 'desconly': True})

        # Delforward
        failed_forwards = l2.rpc.listforwards('failed')['forwards']
        local_failed_forwards = l2.rpc.listforwards('local_failed')['forwards']
        if len(local_failed_forwards) > 0 and 'in_htlc_id' in local_failed_forwards[0]:
            update_example(node=l2, method='delforward', params={'in_channel': c12, 'in_htlc_id': local_failed_forwards[0]['in_htlc_id'], 'status': 'local_failed'})
        if len(failed_forwards) > 0 and 'in_htlc_id' in failed_forwards[0]:
            update_example(node=l2, method='delforward', params={'in_channel': c12, 'in_htlc_id': failed_forwards[0]['in_htlc_id'], 'status': 'failed'})
        update_example(node=l2, method='dev-forget-channel', params={'id': l3.info['id'], 'short_channel_id': c23, 'force': True}, description=[f'Forget a channel by short channel id when peer has multiple channels:'])

        # Delnetworkevent
        dl_nwk_res1 = l2.rpc.listnetworkevents(id=l3.info['id'], index='created', limit=3)
        update_example(node=l2, method='delnetworkevent', params={'created_index': dl_nwk_res1['networkevents'][-1]['created_index']})

        # Autoclean
        update_example(node=l2, method='autoclean-once', params=['failedpays', 1])
        update_example(node=l2, method='autoclean-once', params=['succeededpays', 1])
        update_example(node=l2, method='autoclean-status', params={'subsystem': 'expiredinvoices'})
        update_example(node=l2, method='autoclean-status', params={})
        logger.info('Auto-clean and Delete Done!')
    except Exception as e:
        logger.error(f'Error in generating autoclean and delete examples: {e}')
        raise


def generate_backup_recovery_examples(node_factory, l4, l5, l6, regenerate_blockchain):
    """Node backup and recovery examples"""
    try:
        logger.info('Backup and Recovery Start...')

        # New node l13 used for recover and exposesecret examples
        l13 = node_factory.get_node(options={'exposesecret-passphrase': "test_exposesecret"}, no_entropy=True, base_portnum=BASE_PORTNUM)
        update_example(node=l13, method='exposesecret', params={'passphrase': 'test_exposesecret'})
        update_example(node=l13, method='exposesecret', params=['test_exposesecret', 'cln2'])

        update_example(node=l5, method='makesecret', params=['73636220736563726574'])
        update_example(node=l5, method='makesecret', params={'string': 'scb secret'})
        emergencyrecover_res1 = l4.rpc.emergencyrecover()
        emergencyrecover_res1['stubs'].sort()
        update_example(node=l4, method='emergencyrecover', params={}, response=emergencyrecover_res1)
        update_example(node=l4, method='getemergencyrecoverdata', params={}, response={
            'filedata': '01' * 827,
            'can_create_penalty': True,
            'backed_up_channel_ids': ['0000000000000000000000000000000000000000000000000000000000000000'],
        })
        backup_l4 = update_example(node=l4, method='staticbackup', params={})

        # Recover channels
        l4.stop()
        os.unlink(os.path.join(l4.daemon.lightning_dir, TEST_NETWORK, 'lightningd.sqlite3'))
        l4.start()
        time.sleep(1)
        recoverchannel_res1 = l4.rpc.recoverchannel(backup_l4['scb'])
        recoverchannel_res1['stubs'].sort()
        update_example(node=l4, method='recoverchannel', params={'scb': backup_l4['scb']}, response=recoverchannel_res1)
        # Emergency recover
        l5.stop()
        os.unlink(os.path.join(l5.daemon.lightning_dir, TEST_NETWORK, 'lightningd.sqlite3'))
        l5.start()
        time.sleep(1)
        emergencyrecover_res2 = l5.rpc.emergencyrecover()
        emergencyrecover_res2['stubs'].sort()
        update_example(node=l5, method='emergencyrecover', params={}, response=emergencyrecover_res2)

        # Recover
        def get_hsm_mmnemonic(n):
            """Returns 12 word mmnemonic"""
            try:
                hsmfile = os.path.join(n.daemon.lightning_dir, TEST_NETWORK, "hsm_secret")
                mmnemonic = subprocess.check_output(["lightning-hsmtool", "getsecret", hsmfile, "leet"]).decode('utf-8').strip()
                return mmnemonic
            except Exception as e:
                logger.error(f'Error in getting mmnemonic: {e}')
                raise

        l6mmnemonic = get_hsm_mmnemonic(l6)
        l13mmnemonic = get_hsm_mmnemonic(l13)
        update_example(node=l6, method='recover', params={'hsmsecret': l6mmnemonic})
        update_example(node=l13, method='recover', params={'hsmsecret': l13mmnemonic})
        logger.info('Backup and Recovery Done!')
    except Exception as e:
        logger.error(f'Error in generating backup and recovery examples: {e}')
        raise


def generate_list_examples(bitcoind, l1, l2, l3, c12, c23_2, c34_2, inv_l31, inv_l32, offer_l23, inv_req_l1_l22, address_l22):
    """Generates lists rpc examples"""
    try:
        logger.info('Lists Start...')
        # Make sure all nodes are caught up.
        sync_blockheight(bitcoind, [l1, l2, l3])
        # All HTLCs/forwards must be fully settled before reading listhtlcs,
        # listforwards, or listsendpays, since those otherwise race the
        # payment flows fired off earlier in the run.
        wait_for_htlcs_settled([l1, l2, l3])
        # l3's wallet-tracked tx history updates asynchronously, so any
        # earlier close/fundchannel touching l3's wallet may not be
        # recorded yet even long after it happened. Wait for it to
        # stabilize before listtransactions is captured, or entries
        # flicker in/out non-deterministically.
        wait_for_wallet_txs(l3)
        # Transactions Lists
        listfunds_res1 = l2.rpc.listfunds()
        update_example(node=l2, method='listfunds', params={}, response=listfunds_res1)

        listforwards_res1 = l2.rpc.listforwards(in_channel=c12, out_channel=c23_2, status='settled')
        update_example(node=l2, method='listforwards', params={'in_channel': c12, 'out_channel': c23_2, 'status': 'settled'}, response=listforwards_res1)
        listforwards_res2 = l2.rpc.listforwards()
        update_example(node=l2, method='listforwards', params={}, response=listforwards_res2)

        listinvoices_res1 = l2.rpc.listinvoices(label='lbl_l21')
        update_example(node=l2, method='listinvoices', params={'label': 'lbl_l21'}, response=listinvoices_res1)
        listinvoices_res2 = l2.rpc.listinvoices()
        update_example(node=l2, method='listinvoices', params={}, response=listinvoices_res2)

        listhtlcs_res1 = l1.rpc.listhtlcs(c12)
        update_example(node=l1, method='listhtlcs', params=[c12], response=listhtlcs_res1)
        listhtlcs_res2 = l1.rpc.listhtlcs(index='created', start=4, limit=1)
        update_example(node=l1, method='listhtlcs', params={'index': 'created', 'start': 4, 'limit': 1}, response=listhtlcs_res2)

        listsendpays_res1 = l1.rpc.listsendpays(bolt11=inv_l31['bolt11'])
        update_example(node=l1, method='listsendpays', params={'bolt11': inv_l31['bolt11']}, response=listsendpays_res1)
        listsendpays_res2 = l1.rpc.listsendpays()
        update_example(node=l1, method='listsendpays', params={}, response=listsendpays_res2)

        listpays_res1 = l2.rpc.listpays(bolt11=inv_l32['bolt11'])
        update_example(node=l2, method='listpays', params={'bolt11': inv_l32['bolt11']}, response=listpays_res1)
        listpays_res2 = l2.rpc.listpays()
        update_example(node=l2, method='listpays', params={}, response=listpays_res2)

        update_example(node=l3, method='listtransactions', params={})
        listclosedchannels_res1 = l2.rpc.listclosedchannels()
        update_example(node=l2, method='listclosedchannels', params={}, response=listclosedchannels_res1)

        update_example(node=l2, method='listconfigs', params={'config': 'network'})
        update_example(node=l2, method='listconfigs', params={'config': 'experimental-dual-fund'})
        l2.rpc.jsonschemas = {}
        listconfigs_res3 = l2.rpc.listconfigs()
        update_example(node=l2, method='listconfigs', params={}, response=listconfigs_res3)

        update_example(node=l2, method='listsqlschemas', params={'table': 'offers'})
        update_example(node=l2, method='listsqlschemas', params=['closedchannels'])

        listpeerchannels_res1 = l2.rpc.listpeerchannels(l1.info['id'])
        update_example(node=l2, method='listpeerchannels', params={'id': l1.info['id']}, response=listpeerchannels_res1)
        listpeerchannels_res2 = l2.rpc.listpeerchannels()
        update_example(node=l2, method='listpeerchannels', params={}, response=listpeerchannels_res2)

        update_example(node=l1, method='listchannels', params={'short_channel_id': c12})
        # l4 lost its db (recoverchannel), so l3<->l4 can never resume.  l3's side
        # is disabled once closing: l3 drops to chain itself when l4 rejects the
        # reestablish (AWAITING_UNILATERAL), or our close() gets there first.
        # Do not mine: we want it closing (disabled, still in gossip), not gone.
        try:
            l3.rpc.close(c34_2, unilateraltimeout=1)
        except RpcError as e:
            if 'AWAITING_UNILATERAL' not in str(e):
                raise
        wait_for(lambda: [c['active'] for c in l3.rpc.listchannels(c34_2)['channels'] if c['source'] == l3.info['id']] == [False])
        update_example(node=l3, method='listchannels', params={})

        listnodes_res1 = l2.rpc.listnodes(l3.info['id'])
        update_example(node=l2, method='listnodes', params={'id': l3.info['id']}, response=listnodes_res1)
        listnodes_res2 = l2.rpc.listnodes()
        update_example(node=l2, method='listnodes', params={}, response=listnodes_res2)

        listpeers_res1 = l2.rpc.listpeers(l3.info['id'])
        update_example(node=l2, method='listpeers', params={'id': l3.info['id']}, response=listpeers_res1)
        listpeers_res2 = l2.rpc.listpeers()
        update_example(node=l2, method='listpeers', params={}, response=listpeers_res2)

        update_example(node=l2, method='listdatastore', params={'key': ['employee']})
        update_example(node=l2, method='listdatastore', params={'key': 'somekey'})

        listoffers_res1 = l2.rpc.listoffers(active_only=True)
        update_example(node=l2, method='listoffers', params={'active_only': True}, response=listoffers_res1)
        listoffers_res2 = l2.rpc.listoffers(offer_id=offer_l23['offer_id'])
        update_example(node=l2, method='listoffers', params=[offer_l23['offer_id']], response=listoffers_res2)

        update_example(node=l2, method='listinvoicerequests', params=[inv_req_l1_l22['invreq_id']])
        listinvoicerequests_res2 = l2.rpc.listinvoicerequests()
        update_example(node=l2, method='listinvoicerequests', params={}, response=listinvoicerequests_res2)
        update_example(node=l2, method='listaddresses', params=[address_l22['p2tr']])
        update_example(node=l2, method='listaddresses', params={'start': 6, 'limit': 2})
        listnetworkevents_res1 = l2.rpc.listnetworkevents()
        update_example(node=l2, method='listnetworkevents', params={}, response=listnetworkevents_res1)
        listnetworkevents_res2 = l2.rpc.listnetworkevents(id=l3.info['id'], index='created', limit=3)
        update_example(node=l2, method='listnetworkevents', params={'id': l3.info['id'], 'index': 'created', 'limit': 3}, response=listnetworkevents_res2)
        logger.info('Lists Done!')
    except Exception as e:
        logger.error(f'Error in generating lists examples: {e}')
        raise


def generate_currencyrate_examples(l3):
    """Generates plugin currencyrate examples"""
    try:
        logger.info('Currencyrate Start...')
        list_currencies_res1 = l3.rpc.listcurrencyrates(currency='USD')
        update_example(node=l3, method='listcurrencyrates', params={'currency': 'USD'}, response=list_currencies_res1)
        currencyconvert_res1 = l3.rpc.currencyconvert(amount=100, currency='USD')
        update_example(node=l3, method='currencyconvert', params={'amount': 100, 'currency': 'USD'}, response=currencyconvert_res1)
        currencyrate_res1 = l3.rpc.currencyrate(currency="USD")
        update_example(node=l3, method='currencyrate', params={'currency': 'USD'}, description=["Get the median BTC/USD rate across all configured sources:"], response=currencyrate_res1)
        currencyrate_res2 = l3.rpc.currencyrate(currency='USD', source='fast')
        update_example(node=l3, method='currencyrate', params={'currency': 'USD', 'source': 'fast'}, description=["Get the BTC/USD rate from the 'fast' source only:"], response=currencyrate_res2)
        logger.info('Currencyrate Done!')
    except Exception as e:
        logger.error(f'Error in generating currencyrate examples: {e}')


def generate_clnrest_examples(node_factory):
    """Generate clnrest plugin examples (needs a node with clnrest enabled)"""
    try:
        logger.info('Clnrest starts...')
        rest_port = str(node_factory.get_unused_port())
        rest_protocol = 'http'
        rest_certs = node_factory.directory + '/clnrest-certs'
        l_rest = node_factory.get_node(options={'clnrest-port': rest_port, 'clnrest-protocol': rest_protocol, 'clnrest-certs': rest_certs})
        base_url = f'{rest_protocol}://127.0.0.1:{rest_port}'
        l_rest.daemon.logsearch_start = 0
        l_rest.daemon.wait_for_log(r'plugin-clnrest: REST server running at ' + base_url)
        update_example(node=l_rest, method='clnrest-register-path',
                       params={'path': '/custom/endpoint/{user}', 'rpc_method': 'custom-rpc-method',
                               'http_method': 'GET', 'rune_required': False})
        update_example(node=l_rest, method='clnrest-register-path',
                       params={'path': '/v1/superpay', 'rpc_method': 'superpay',
                               'http_method': 'POST', 'rune_required': True,
                               'rune_restrictions': {'method': 'pay'}})
        logger.info('Clnrest Done!')
    except Exception as e:
        logger.error(f'Error in generating clnrest examples: {e}')


@pytest.fixture(autouse=True)
def setup_logging():
    logger.setLevel(logging.DEBUG)
    formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s", "%H:%M:%S")
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)
    file_handler = logging.FileHandler(LOG_FILE)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)


@unittest.skipIf(not GENERATE_EXAMPLES, 'Generates examples for doc/schema/lightning-*.json files.')
@pytest.mark.parametrize('bitcoind', [False], indirect=True)
def test_generate_examples(node_factory, bitcoind, executor, fake_rateserver):
    """Re-generates examples for doc/schema/lightning-*.json files"""

    # Change this to True to regenerate bitcoin block & wallet.
    regenerate_blockchain = (os.environ.get("REGENERATE_BLOCKCHAIN") == "1")
    wallet_exists = os.access("tests/data/autogenerate-bitcoind-wallet.dat", os.F_OK)

    # Make sure we can get the ports we expect.
    check_ports(range(BASE_PORTNUM + 1, BASE_PORTNUM + 40))

    # Make sure bitcoind doesn't steal our ports!
    bitcoind.set_port(BASE_PORTNUM)

    try:
        global ALL_RPC_EXAMPLES, REGENERATING_RPCS

        if regenerate_blockchain:
            if wallet_exists:
                bitcoind.start(wallet_file="tests/data/autogenerate-bitcoind-wallet.dat")
            else:
                bitcoind.start()
        else:
            # This was created by bitcoind.rpc.backupwallet.  Probably unnecessary,
            # but reduces gratuitous differences if we have to regenerate the blockchain.
            bitcoind.start(wallet_file="tests/data/autogenerate-bitcoind-wallet.dat")
            with open("tests/data/autogenerate-bitcoin-blocks.json", "r") as f:
                canned_blocks = json.load(f)
            bitcoind.set_canned_blocks(canned_blocks)

        info = bitcoind.rpc.getblockchaininfo()
        assert info['blocks'] == 0
        print(bitcoind.rpc.listwallets())
        # 102 is a funny story.  When we *submitblock* the first 101 blocks,
        # our wallet balance is 0.  When we *generate* the frist 101 blocks,
        # our wallet balance is 50.
        if info['blocks'] < 102:
            bitcoind.generate_block(102 - info['blocks'])
        assert bitcoind.rpc.getbalance() > 0

        def list_all_examples():
            """list all methods used in 'update_example' calls to ensure that all methods are covered"""
            try:
                methods = []
                file_path = os.path.abspath(__file__)

                # Parse and traverse this file's content to list all methods & file names
                with open(file_path, "r") as file:
                    file_content = file.read()
                tree = ast.parse(file_content)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'update_example':
                        for keyword in node.keywords:
                            if (keyword.arg == 'method' and isinstance(keyword.value, ast.Constant)):
                                if keyword.value.value not in methods:
                                    methods.append(keyword.value.value)
                return methods
            except Exception as e:
                logger.error(f'Error in listing all examples: {e}')
                raise

        def list_missing_examples():
            """Checks for missing example & log an error if missing."""
            try:
                missing_examples = ''
                for file_name in os.listdir('doc/schemas'):
                    if not file_name.endswith('.json'):
                        continue
                    file_name_str = str(file_name).replace('.json', '')
                    # Log an error if the method is not in the list
                    if file_name_str not in ALL_RPC_EXAMPLES and file_name_str not in IGNORE_RPCS_LIST:
                        missing_examples = missing_examples + f"'{file_name_str}', "
                if missing_examples != '':
                    raise MissingExampleError(f"Missing {missing_examples.count(', ')} Examples For: [{missing_examples.rstrip(', ')}]")
            except MissingExampleError:
                raise
            except Exception as e:
                logger.error(f'Error in listing missing examples: {e}')
                raise

        ALL_RPC_EXAMPLES = list_all_examples()
        logger.info(f'This test can reproduce examples for {len(ALL_RPC_EXAMPLES)} methods: {ALL_RPC_EXAMPLES}')
        logger.warning(f'This test ignores {len(IGNORE_RPCS_LIST)} rpc methods: {IGNORE_RPCS_LIST}')
        REGENERATING_RPCS = [rpc.strip() for rpc in os.getenv("REGENERATE").split(', ')] if os.getenv("REGENERATE") else ALL_RPC_EXAMPLES
        list_missing_examples()

        # We make sure everyone is on predicable time
        os.environ['CLN_DEV_SET_TIME'] = '1738000000'

        l1, l2, l3, l4, l5, l6, c12, c23, c25 = setup_test_nodes(node_factory, bitcoind, regenerate_blockchain, fake_rateserver)
        c23_2, c23res2, c34_2, inv_l11, inv_l21, inv_l22, inv_l31, inv_l32, inv_l34 = generate_transactions_examples(l1, l2, l3, l4, l5, c25, bitcoind)
        rune_l21 = generate_runes_examples(l1, l2, l3)
        generate_datastore_examples(l2)
        generate_coinmvt_examples(l2)
        generate_bookkeeper_examples(l2, l3, c23res2['channel_id'])
        offer_l23, inv_req_l1_l22 = generate_offers_renepay_examples(l1, l2, inv_l21, inv_l34)
        generate_askrene_examples(l1, l2, l3, c12, c23_2)
        generate_wait_examples(l1, l2, bitcoind, executor)
        address_l22 = generate_utils_examples(l1, l2, l3, l4, l5, l6, c23_2, c34_2, inv_l11, inv_l22, rune_l21, bitcoind, executor)
        generate_splice_examples(node_factory, bitcoind, regenerate_blockchain)
        generate_channels_examples(node_factory, bitcoind, l1, l3, l4, l5, regenerate_blockchain)
        generate_autoclean_delete_examples(l1, l2, l3, l4, l5, c12, c23)
        generate_backup_recovery_examples(node_factory, l4, l5, l6, regenerate_blockchain)
        generate_list_examples(bitcoind, l1, l2, l3, c12, c23_2, c34_2, inv_l31, inv_l32, offer_l23, inv_req_l1_l22, address_l22)
        generate_currencyrate_examples(l3)
        generate_clnrest_examples(node_factory)
        generate_splicein_spliceout_examples(node_factory, bitcoind)
        update_examples_in_schema_files()
        logger.info('All Done!!!')
    except Exception as e:
        logger.error(e, exc_info=True)
        sys.exit(1)

    if regenerate_blockchain:
        with open("tests/data/autogenerate-bitcoin-blocks.json", "w") as blockfile:
            print(json.dump(bitcoind.save_blocks(), blockfile))
        logger.info('tests/data/autogenerate-bitcoin-blocks.json updated')

        # Very first run, we can dump wallet too.
        if not wallet_exists:
            bitcoind.rpc.backupwallet("tests/data/autogenerate-bitcoind-wallet.dat")
            logger.info('tests/data/autogenerate-bitcoind-wallet.dat regenerated')

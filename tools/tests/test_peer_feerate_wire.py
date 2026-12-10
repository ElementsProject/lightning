"""Peer decoders must reject unchecked on-chain feerates."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def generate(csv, page='impl', enum_name='peer_wire'):
    """Run the same command-line interface used by the build."""
    return subprocess.run([sys.executable, ROOT / 'tools/generate-wire.py', '-s',
                           '--page', page, 'test.h', enum_name],
                          input=csv, capture_output=True, text=True)


def generated(csv, page='impl', enum_name='peer_wire'):
    """Return generated output, with stderr preserved for a useful failure."""
    result = generate(csv, page, enum_name)
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_peer_schema():
    # Every current sat/kw field must use the checked decoder.
    csv = (ROOT / 'wire/peer_wire.csv').read_text()
    impl = generated(csv)
    actual = {}
    for msg, body in re.findall(r'bool fromwire_(\w+)_with_feerate_error\([^\n]*\)\n\{(.*?)^\}',
                                impl, re.S | re.M):
        actual[msg] = re.findall(r'\*(\w+) = fromwire_peer_feerate_checked\(', body)
    assert actual == {
        'tx_init_rbf': ['feerate'],
        'open_channel': ['feerate_per_kw'],
        'open_channel2': ['funding_feerate_perkw', 'commitment_feerate_perkw'],
        'splice_init': ['funding_feerate_perkw'],
        'update_fee': ['feerate_per_kw'],
    }


@pytest.mark.parametrize('member', ['value', 'rate'])
def test_future_fields(member):
    # Cover each place a new field can appear: a subtype, message or TLV.
    csv = f'''subtype,candidate
subtypedata,candidate,commitment_fee_rate_per_kw,u32,
msgtype,new_proposal,1
msgdata,new_proposal,funding_feerate,u32,
tlvtype,new_proposal_tlvs,offer_feerate,1
tlvdata,new_proposal_tlvs,offer_feerate,{member},u32,
'''
    peer = generated(csv)
    assert peer.count('fromwire_peer_feerate(') == 2
    assert '*funding_feerate = fromwire_peer_feerate_checked(' in peer

    # Internal wire protocols carry local rates, not untrusted peer input.
    assert 'peer_feerate' not in generated(csv, enum_name='channeld_wire')


@pytest.mark.parametrize(('field', 'encoding'), [('feerate', 'u64'), ('feerate_perkb', 'u32')])
def test_unknown_encoding_needs_a_decision(field, encoding):
    # Do not silently use the u32 decoder when the encoding or unit is unknown.
    result = generate(f'msgtype,proposal,1\nmsgdata,proposal,{field},{encoding},\n')
    assert result.returncode != 0
    assert f'proposal.{field}:' in result.stderr


def test_ambiguous_feerate_record_needs_a_named_member():
    csv = '''tlvtype,proposal_tlvs,offer_feerate,1
tlvdata,proposal_tlvs,offer_feerate,rate,u32,
tlvdata,proposal_tlvs,offer_feerate,height,u32,
'''
    result = generate(csv)
    assert result.returncode != 0
    assert 'proposal_tlvs.offer_feerate: name the sat/kw feerate field explicitly' in result.stderr
    assert generated(csv.replace(',rate,u32,', ',feerate,u32,')).count('fromwire_peer_feerate(') == 1

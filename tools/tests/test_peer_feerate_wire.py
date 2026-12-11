"""Peer decoders must reject unchecked on-chain feerates."""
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
    assert generated(csv).count('fromwire_peer_feerate(') == 6


def test_future_fields():
    # Cover each place a new field can appear: a subtype, message or TLV.
    csv = '''subtype,candidate
subtypedata,candidate,commitment_fee_rate_per_kw,u32,
msgtype,new_proposal,1
msgdata,new_proposal,funding_feerate,u32,
tlvtype,new_proposal_tlvs,offer_feerate,1
tlvdata,new_proposal_tlvs,offer_feerate,value,u32,
'''
    peer = generated(csv)
    assert peer.count('fromwire_peer_feerate(') == 3

    # Internal wire protocols carry local rates, not untrusted peer input.
    assert 'peer_feerate' not in generated(csv, enum_name='channeld_wire')


@pytest.mark.parametrize(('field', 'encoding'), [('feerate', 'u64'), ('feerate_perkb', 'u32')])
def test_unknown_encoding_needs_a_decision(field, encoding):
    # Do not silently use the u32 decoder when the encoding or unit is unknown.
    result = generate(f'msgtype,proposal,1\nmsgdata,proposal,{field},{encoding},\n')
    assert result.returncode != 0
    assert f'proposal.{field}:' in result.stderr

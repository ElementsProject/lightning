#!/usr/bin/env python3
"""Tests for tools/reprobuild that need neither nix, docker nor the network.

Every external command is replaced by a recorder, so each test checks what
the driver would run, not what those tools do.

Run with: uv run pytest tools/tests/test_reprobuild.py
"""
import argparse
import importlib.machinery
import importlib.util
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent


def load_reprobuild():
    loader = importlib.machinery.SourceFileLoader('reprobuild', str(TOOLS / 'reprobuild'))
    spec = importlib.util.spec_from_loader('reprobuild', loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules['reprobuild'] = module
    loader.exec_module(module)
    return module


reprobuild = load_reprobuild()

VER = 'v99.01rc1'
REV = 'a' * 40
GITHUB_REPO = 'ElementsProject/lightning'


@pytest.fixture
def publish(tmp_path, monkeypatch):
    """Run verb_publish against a fake release dir; return every command."""
    out = tmp_path / 'release'
    out.mkdir()
    (out / 'clightning-src.zip').write_text('zip')
    (out / f'SHA256SUMS-{VER}').write_text(
        f'# rev {REV}\n{"0" * 64}  clightning-src.zip\n')
    (out / f'SHA256SUMS-{VER}.asc').write_text('sig')
    for image in ('lightningd', 'lightningd-vls'):
        (out / 'docker' / image).mkdir(parents=True)

    calls = []
    notes = []

    def fake_run(*cmd, capture=False, check=True, **kw):
        calls.append(list(cmd))
        if cmd[:3] == ('gh', 'release', 'create'):
            notes.append(Path(cmd[cmd.index('--notes-file') + 1]).read_text())
        if cmd[:3] == ('git', '-C', str(tmp_path)) and cmd[3] == 'tag':
            return VER
        if cmd[:3] == ('git', '-C', str(tmp_path)) and cmd[3] == 'rev-parse':
            return REV
        if cmd[:2] == ('gh', 'api'):
            return 'disabled_manually'
        return ''

    def fake_subprocess_run(cmd, **kw):
        calls.append(list(cmd))
        # ls-remote --exit-code: the tag is not on GitHub yet.
        return types.SimpleNamespace(returncode=2, stdout='', stderr='')

    # Replace the modules only as reprobuild sees them: pytest's own plugins
    # call the real subprocess.run during the test.
    monkeypatch.setattr(reprobuild, 'run', fake_run)
    monkeypatch.setattr(reprobuild, 'subprocess', types.SimpleNamespace(
        run=fake_subprocess_run, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT))
    monkeypatch.setattr(reprobuild, 'shutil', types.SimpleNamespace(
        which=lambda name: f'/usr/bin/{name}',
        rmtree=shutil.rmtree, copyfile=shutil.copyfile))
    monkeypatch.setattr(reprobuild, 'sha256', lambda path: '0' * 64)

    d = reprobuild.Driver(args=argparse.Namespace(out=str(out), latest=False),
                          top=tmp_path)
    labels = {'org.opencontainers.image.version': VER,
              'org.opencontainers.image.revision': REV}
    stubs = {
        'prepare_tree': lambda: None,
        'version': lambda: VER,
        'vls_version': lambda: '',
        'publish_vars': lambda: {
            'PUBLISH_GITHUB_REPO': GITHUB_REPO,
            'PUBLISH_BASE_URL': 'https://example.invalid/bucket',
            'REPRO_S3_BUCKET': 'bucket'},
        'github_remote': lambda repo: 'upstream',
        'good_sigs': lambda manifest, prefix: 3,
        'manifest_files': lambda ver, vlsver: ['clightning-src.zip'],
        'rclone_args': lambda v: ['rclone'],
        'oci_platform_digests': lambda layout: [('linux/amd64', 'sha256:1')],
        'oci_image_labels': lambda layout, platform: labels,
        'oci_index_digest': lambda layout: 'sha256:2',
        'skopeo': lambda *args, capture=False: calls.append(['skopeo', *args]) or '',
    }
    for name, fn in stubs.items():
        monkeypatch.setattr(d, name, fn)

    d.verb_publish()
    return types.SimpleNamespace(calls=calls, notes=notes, top=tmp_path)


@pytest.mark.xfail(strict=True)
def test_publish_release_goes_to_github_repo(publish):
    create = next(c for c in publish.calls if c[:3] == ['gh', 'release', 'create'])
    assert create[create.index('--repo') + 1] == GITHUB_REPO
    assert f'https://github.com/{GITHUB_REPO}/tree/{VER}/contrib/keys' in publish.notes[0]


def test_publish_images_go_to_docker_hub(publish):
    pushes = [c for c in publish.calls if c[:2] == ['skopeo', 'copy']]
    assert pushes and all(
        c[-1] == f'docker://docker.io/elementsproject/lightningd:{VER}' for c in pushes)


def test_publish_tag_goes_to_github_remote(publish):
    assert ['git', '-C', str(publish.top), 'push', 'upstream',
            f'refs/tags/{VER}'] in publish.calls

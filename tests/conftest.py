import json
import os
import pytest

from pyln.testing.utils import EXPERIMENTAL_DUAL_FUND, VALGRIND, SLOW_MACHINE


def pytest_addoption(parser):
    parser.addoption(
        "--balanced-group",
        action="store",
        default=None,
        help="Run shard G of N using duration-balanced LPT bin-packing (format: G/N, 1-indexed)",
    )


def _skip_reason(item):
    open_versions = [mark.args[0] for mark in item.iter_markers(name='openchannel')]
    if open_versions:
        if 'v1' not in open_versions and not EXPERIMENTAL_DUAL_FUND:
            return 'v2-only test, EXPERIMENTAL_DUAL_FUND=0'
        if 'v2' not in open_versions and EXPERIMENTAL_DUAL_FUND:
            return 'v1-only test, EXPERIMENTAL_DUAL_FUND=1'
    elif EXPERIMENTAL_DUAL_FUND:
        return 'v1-only test, EXPERIMENTAL_DUAL_FUND=1'
    if "slow_test" in item.keywords and VALGRIND and SLOW_MACHINE:
        return "Skipping slow tests under VALGRIND"
    return None


def pytest_collection_modifyitems(config, items):
    spec = config.getoption("--balanced-group")
    if not spec:
        return
    try:
        group_s, count_s = spec.split("/", 1)
        group = int(group_s)
        count = int(count_s)
        if not (1 <= group <= count):
            raise ValueError
    except ValueError:
        raise pytest.UsageError(
            f"--balanced-group expects G/N with 1 <= G <= N, got {spec!r}"
        )

    if count == 1:
        return

    # Refresh periodically from CI report.xml artifacts via tools/update-test-durations.py.
    dur_file = "test_durations_valgrind.json" if VALGRIND else "test_durations.json"
    dur_path = os.path.join(os.path.dirname(__file__), dur_file)
    try:
        with open(dur_path, "r") as f:
            durations = json.load(f)
    except OSError:
        durations = {}

    default_dur = 20.0 if VALGRIND else 3.0

    def weight(item):
        if _skip_reason(item) is not None:
            return 0.001
        nid = item.nodeid
        if nid.startswith("tests/"):
            nid = nid[len("tests/"):]
        return float(durations.get(nid, default_dur))

    # Longest Processing Time first (LPT) greedy bin-packing across shards.
    # Preserve original collection order within each shard so heavy/multi-node
    # tests are spread naturally instead of all launching simultaneously at t=0.
    orig_pos = {id(it): pos for pos, it in enumerate(items)}
    weighted = sorted(
        ((weight(it), it.nodeid, it) for it in items),
        key=lambda t: (-t[0], t[1]),
    )
    loads = [0.0] * count
    buckets = [[] for _ in range(count)]
    for w, _, it in weighted:
        idx = min(range(count), key=lambda i: (loads[i], i))
        buckets[idx].append(it)
        loads[idx] += w

    selected = buckets[group - 1]
    selected.sort(key=lambda it: orig_pos[id(it)])
    items[:] = selected


# This function is based upon the example of how to
# "[make] test result information available in fixtures" at:
#  https://pytest.org/latest/example/simple.html#making-test-result-information-available-in-fixtures
# and:
#  https://github.com/pytest-dev/pytest/issues/288
@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(item, call):
    # execute all other hooks to obtain the report object
    outcome = yield
    rep = outcome.get_result()

    # set a report attribute for each phase of a call, which can
    # be "setup", "call", "teardown"

    setattr(item, "rep_" + rep.when, rep)


def pytest_configure(config):
    config.addinivalue_line("markers",
                            "slow_test: slow tests aren't run under Valgrind")
    config.addinivalue_line("markers",
                            "openchannel: Limit this test to only run 'v1' or 'v2' openchannel protocol")
    config.addinivalue_line("markers",
                            "vls: mark test as using VLS (Validating Lightning Signer) for signing operations")

    # VLS testing is opt-in via exactly `-m vls`. Without it, vls-marked
    # tests still run but are forced to use_vls=False (see fixtures.py).
    # With it, abort the session early if the signer is not available.
    if (config.getoption("markexpr") or "").strip() == "vls":
        if not os.environ.get('REMOTE_SIGNER_PATH') and not os.environ.get('VLS_AUTO_BUILD'):
            raise pytest.UsageError(
                'VLS tests selected via `-m vls` but neither REMOTE_SIGNER_PATH '
                '(path to a pre-built vlsd) nor VLS_AUTO_BUILD=1 is set.'
            )
        if os.environ.get('REMOTE_SIGNER_PATH') and os.environ.get('VLS_AUTO_BUILD'):
            raise pytest.UsageError(
                'REMOTE_SIGNER_PATH and'
                'VLS_AUTO_BUILD are mutually exclusive'
            )
        # If a node's signer fails to start right away, its peers may
        # still be starting and outlive the test.
        if os.environ.get('REMOTE_SIGNER_PATH'):
            vlsd = os.path.expanduser(os.environ['REMOTE_SIGNER_PATH'])
            if os.path.isdir(vlsd):
                vlsd = os.path.join(vlsd, 'vlsd')
            socket = os.path.join(os.path.dirname(vlsd), 'remote_hsmd_socket')
            for path in (vlsd, socket):
                if not os.path.isfile(path):
                    raise pytest.UsageError(
                        f'REMOTE_SIGNER_PATH: {path} does not exist'
                    )


def pytest_runtest_setup(item):
    reason = _skip_reason(item)
    if reason is not None:
        pytest.skip(reason)


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session, exitstatus):
    """Add environment variables to JUnit XML report.

    This hook runs on the master node in pytest-xdist to add properties
    directly to the JUnit XML report. This works around the limitation
    that record_testsuite_property doesn't work with pytest-xdist.

    We use tryfirst=True so we run before the junitxml plugin writes the file.

    See: https://github.com/pytest-dev/pytest/issues/7767
    """
    # Check if we're on the master node (not a worker)
    # Workers have the workeroutput attribute
    if hasattr(session.config, "workeroutput"):
        return

    # Find the LogXML instance among registered plugins
    # We need to search through all plugins because it's not directly accessible
    xml = None
    for plugin in session.config.pluginmanager.get_plugins():
        if hasattr(plugin, "add_global_property"):
            xml = plugin
            break

    if xml is None:
        return

    # List of environment variables to include in the report
    include = [
        "GITHUB_ACTION_REPOSITORY",
        "GITHUB_EVENT_NAME",
        "GITHUB_HEAD_REF",
        "GITHUB_REF_NAME",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_NUMBER",
        "RUNNER_ARCH",
        "RUNNER_OS",
    ]

    # Add properties to the XML report
    for name in include:
        if name in os.environ:
            xml.add_global_property(name, os.environ[name])

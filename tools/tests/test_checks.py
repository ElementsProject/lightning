#!/usr/bin/env python3
"""The spec for the tools/check-*.py source checkers.

Each case here shows a contributor (or their agent) exactly what the
checkers accept and reject, so nobody has to guess from the regexes.

A case with a `gap` documents behaviour we want but do not have yet: it is
an xfail(strict=True), so when the gap is fixed pytest fails the run until
the gap is removed from the case.

Run with: uv run pytest tools/tests/test_checks.py
"""
import importlib.util
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))

import added_lines  # noqa: E402


def load(name):
    """Import a hyphenated tools/ script as a module."""
    modname = name.replace('-', '_')
    spec = importlib.util.spec_from_file_location(modname, TOOLS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[modname] = module
    spec.loader.exec_module(module)
    return module


def every_line_added(module):
    def complaints(text):
        added = set(range(1, text.count('\n') + 2))
        return list(module.problems('x.c', text, added))
    return complaints


check_comments = load('check-comments')
check_commit_msgs = load('check-commit-msgs')
check_unused_functions = load('check-unused-functions')

COMPLAINTS = {
    'comments': every_line_added(check_comments),
    'commit-msgs': lambda message: list(check_commit_msgs.problems(message)),
    'tab-indent': every_line_added(load('check-tab-indent')),
    'take-parent': every_line_added(load('check-take-parent')),
}


def case(check, ok, text, id, gap=None):
    marks = [pytest.mark.xfail(strict=True, reason=gap)] if gap else []
    return pytest.param(check, ok, text, id=f'{check}:{id}', marks=marks)


CASES = [
    # Added comments must describe the code, not the change.
    case('comments', True, '/* Send the message to the peer. */\n',
         'describes-the-code'),
    case('comments', True,
         '/* We sign this commitment and revoke the old one. */\n',
         'commitment-is-not-a-git-commit'),
    case('comments', True,
         '/* BOLT #2:\n' + ' * quoted spec text\n' * 10 + ' */\n',
         'bolt-quote-may-be-long'),
    case('comments', True,
         '/*~ This walkthrough comment teaches the reader,\n'
         + ' * and tutorial prose takes room.\n' * 10 + ' */\n',
         'tutorial-comment-may-be-long'),
    case('comments', True, '\t/* one\n\t * two\n\t * three\n\t * four */\n',
         'indented-four-lines-is-at-the-limit'),
    case('comments', False, '/* This fix handles the crash. */\n',
         'narrates-the-change'),
    case('comments', False, '/* The old implementation used a list. */\n',
         'describes-removed-code'),
    case('comments', False, '/* See PR #9748 for details. */\n',
         'cites-a-pull-request'),
    case('comments', False, '/* Added per review feedback. */\n',
         'cites-a-review'),
    case('comments', False,
         '/* See channeld/channeld.c:123 for the caller. */\n',
         'points-at-a-line-number'),
    case('comments', False, '/* one\n' + ' * filler\n' * 7 + ' */\n',
         'nine-lines-at-margin-is-over-the-limit'),
    case('comments', False,
         '\t/* one\n\t * two\n\t * three\n\t * four\n\t * five */\n',
         'five-indented-lines-is-over-the-limit'),
    case('comments', False,
         '/* kept per review; BOLT semantics unchanged */\n',
         'the-word-bolt-is-not-an-exemption'),
    case('comments', True, '/* Sign this commit tx. */\n',
         'commit-tx-is-not-a-git-commit',
         gap='"this commit tx" is a commitment transaction'),
    case('comments', True, '/* FIXME: refactor into common/ */\n',
         'fixme-refactor-is-allowed',
         gap='the style guide endorses FIXME: refactor notes'),
    case('comments', True,
         '/* As requested by the peer, forget the channel. */\n',
         'peer-requests-are-not-review-requests',
         gap='"as requested by the peer" is protocol prose'),

    # A commit message must stand on its own after the PR is gone.
    case('commit-msgs', True,
         'wallet: fix incorrect channel_htlcs id migration\n'
         '\nThe migration wrote ids from the wrong table.\n',
         'subsystem-intent-with-body'),
    case('commit-msgs', True,
         'connectd, lightningd: ignore unknown channel errors\n'
         '\nBoth daemons see them.\n',
         'two-subsystems-are-fine'),
    case('commit-msgs', True,
         'Revert "wallet: fix incorrect migration"\n\nIt broke replays.\n',
         'reverts-keep-gits-own-subject'),
    case('commit-msgs', True,
         'lightningd: quote the crash\n\nThe log said:\n\n'
         '  ' + 'x' * 100 + '\n',
         'indented-quoted-output-may-be-wide'),
    case('commit-msgs', True,
         'doc: link the spec\n\n'
         'https://github.com/lightning/bolts/blob/master/'
         '02-peer-protocol.md#channel-establishment-v2\n',
         'urls-may-be-wide'),
    case('commit-msgs', True,
         'wallet: fix migration\n\nWhy.\n\n'
         'Changelog-Fixed: wallet: ' + 'x' * 70 + '\n',
         'trailers-may-be-wide'),
    case('commit-msgs', True, 'build: use -Werror on debug builds\n\nWhy.\n',
         'build-is-a-real-subsystem'),
    case('commit-msgs', False, 'Fix the crash\n\nBody.\n',
         'no-subsystem-prefix'),
    case('commit-msgs', False, 'I Fixed This: lol\n\nBody.\n',
         'prose-is-not-a-subsystem'),
    case('commit-msgs', False, 'wallet: ' + 'long ' * 20 + '\n\nBody.\n',
         'subject-length-is-capped'),
    case('commit-msgs', False,
         'wallet: fix migration\nBody with no blank line.\n',
         'no-blank-line-after-subject'),
    case('commit-msgs', False, 'doc: update\n\n# Overview\n\nText.\n',
         'markdown-headers'),
    case('commit-msgs', False, 'wallet: fix migration\n\n' + 'word ' * 20 + '\n',
         'prose-wider-than-80-columns'),
    case('commit-msgs', False,
         'wallet: fix migration\n\nChanged as discussed in the review.\n',
         'refers-to-the-review'),
    case('commit-msgs', False,
         'wallet: fix migration\n\nThe previous commit added the table.\n',
         'refers-to-a-commit-by-position'),
    case('commit-msgs', False,
         'wallet: fix migration\n\n' + 'A line of prose.\n' * 11,
         'paragraph-longer-than-ten-lines'),
    case('commit-msgs', False, 'fixup! wallet: fix incorrect migration\n',
         'unfolded-fixups-do-not-merge'),
    case('commit-msgs', False, 'squash! wallet: fix incorrect migration\n',
         'unfolded-squashes-do-not-merge'),
    case('commit-msgs', False,
         'fix: release txprepare reservations on send failure\n',
         'fix-is-a-kind-of-change-not-a-subsystem'),
    case('commit-msgs', False, 'chore(deps): bump pyln-client\n',
         'conventional-commit-scopes-are-not-subsystems'),
    case('commit-msgs', False, 'Feat: enhance JUnit XML reporting\n',
         'change-types-are-rejected-in-any-case'),
    case('commit-msgs', True,
         'channeld: resend the last commit tx\n\n'
         'We retransmit the last commit tx we signed.\n',
         'commit-tx-is-not-a-commit-by-position',
         gap='"the last commit tx" is a commitment transaction'),

    # C code is indented with tabs; spaces only align a continuation.
    case('tab-indent', True, 'void f(void)\n{\n\tg();\n}\n',
         'tab-indented-body'),
    case('tab-indent', True,
         'static void subtract(const struct channel *channel,\n'
         '                     struct amount_msat *amount)\n'
         '{\n\tg();\n}\n',
         'aligned-continuation'),
    case('tab-indent', True, '/* one\n * two\n */\nvoid f(void);\n',
         'comment-interior-is-not-code'),
    case('tab-indent', True,
         '#define F(x) do { \\\n        g(x); \\\n} while (0)\n',
         'macro-continuation'),
    case('tab-indent', False, 'void f(void)\n{\n    g();\n}\n',
         'space-indented-body'),
    case('tab-indent', False, 'void f(void)\n{\n \tg();\n}\n',
         'space-before-tab'),

    # take() gives its argument away, so allocate it off NULL.
    case('take-parent', True, 'send(p, take(towire_foo(NULL, x)));\n',
         'take-of-null-allocation'),
    case('take-parent', False, 'send(p, take(towire_foo(tmpctx, x)));\n',
         'take-of-tmpctx-allocation'),
    case('take-parent', False, 'send(p, take(tal_dup(peer, u8, m)));\n',
         'take-of-tal-with-parent'),
    case('take-parent', False, 'msg = towire_foo(NULL, take(script));\n',
         'take-inside-a-wire-call'),
    case('take-parent', False, 'ok = fromwire_foo(ctx, take(msg), &x);\n',
         'take-inside-a-fromwire-call'),
    case('take-parent', False,
         'msg = towire_foo(tmpctx, x);\nsend(p, take(msg));\n',
         'take-of-variable-allocated-off-tmpctx',
         gap='the two-line form from the style guide is not caught yet'),
]


@pytest.mark.parametrize('check,ok,text', CASES)
def test_check(check, ok, text):
    assert (COMPLAINTS[check](text) == []) == ok


@pytest.mark.xfail(strict=True, reason='editing one line of an existing'
                   ' long comment should not fail the whole comment')
def test_partial_edit_of_long_comment():
    text = '/* one\n' + ' * filler\n' * 10 + ' */\n'
    assert list(check_comments.problems('x.c', text, {5})) == []


# A new non-static function needs a caller: these are what counts as a
# definition, and what counts as a call.
@pytest.mark.parametrize('code,names', [
    ('int foo(int x)\n{\n\treturn x;\n}\n', ['foo']),
    ('struct bar *\nfoo(int x)\n{\n\treturn NULL;\n}\n', ['foo']),
    ('static int foo(int x)\n{\n\treturn x;\n}\n', []),
    ('int foo(int x);\n', []),
])
def test_definitions(code, names):
    found = check_unused_functions.definitions(added_lines.code_only(code))
    assert [name for _, name in found] == names


@pytest.mark.parametrize('line,use', [
    ('\tfoo(x);', True),
    ('\treturn foo(x);', True),
    ('\tif (!foo(x))', True),
    ('int foo(int x);', False),
    ('void foo(void)', False),
    ('\tvoid foo(int x);', False),
    ('/* Helper for foo. */ void foo(int x);', False),
])
def test_is_use(line, use):
    assert check_unused_functions.is_use(added_lines.code_only(line),
                                         'foo') == use


def test_code_only_blanks_comments_and_strings_in_place():
    code = 'f("a;b"); /* x\n y */ g(\'c\');\n'
    assert added_lines.code_only(code) == 'f(     );     \n      g(   );\n'


def test_line_of_counts_from_one():
    assert added_lines.line_of('a\nb\nc', 4) == 3

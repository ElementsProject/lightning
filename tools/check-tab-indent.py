#!/usr/bin/env python3
"""Flag added C lines which are indented with spaces.

The C code is indented with TAB characters (see .editorconfig).  Spaces
only align a continuation, under the open paren of the line before:

    static void subtract_received_htlcs(const struct channel *channel,
                                        struct amount_msat *amount)

So a line which starts a new statement -- one after a `;`, `{`, `}` or a
label -- must start with a tab.
"""
import re

import added_lines

PATHSPECS = ['*.c', '*.h', ':(exclude)ccan/', ':(exclude)contrib/']

# After one of these a new statement starts: nothing to align under.
BOUNDARY = re.compile(r'[;:{}]$')


def problems(path, text, added):
    """(line, complaint) for each line which is indented with spaces."""
    previous = ''
    for number, line in enumerate(added_lines.code_only(text).split('\n'), 1):
        stripped = line.rstrip()
        if not stripped or stripped.lstrip().startswith('#'):
            continue
        indent = line[:len(line) - len(line.lstrip())]
        if ' \t' in indent:
            yield number, 'line is indented with spaces before a tab: use tabs'
        elif (indent.startswith(' ') and not previous.endswith('\\')
              and BOUNDARY.search(previous)):
            yield number, 'line is indented with spaces: use tabs'
        previous = stripped


if __name__ == '__main__':
    added_lines.main(PATHSPECS, problems)

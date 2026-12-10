#!/usr/bin/env python3
"""Flag take() of something which was allocated off a parent.

take() gives its argument to the function being called.  Something
allocated only to be given away should be allocated off NULL, so it is
clear that nothing else owns it:

    subd_send_msg(sd, take(towire_foo(NULL, ...)));

The generated marshalling code does not support take() at all: a take()
anywhere in the arguments of a towire_ or fromwire_ call leaks what it
was given.

The allocations recognised are the ones which name their parent first:
anything given tmpctx, and the towire_ and tal functions.
"""
import re

import added_lines

PATHSPECS = ['*.c', '*.h', ':(exclude)ccan/', ':(exclude)contrib/', ':(exclude)external/']

TAKE = re.compile(r'\btake\(\s*(?:\w+\(\s*(tmpctx)\b|(?:towire_\w+|tal\w*)\(\s*(?!NULL\b)(\w+))')
WIRE_CALL = re.compile(r'\b(?:towire|fromwire)_\w+\(')


def wire_takes(code):
    """Offset of each take() inside the arguments of a wire call."""
    for call in WIRE_CALL.finditer(code):
        depth = 1
        for i in range(call.end(), len(code)):
            if code[i] == '(':
                depth += 1
            elif code[i] == ')':
                depth -= 1
                if depth == 0:
                    break
        take = re.compile(r'\btake\(').search(code, call.end(), i)
        if take:
            yield take.start()


def problems(path, text, added):
    code = added_lines.code_only(text)
    for take in TAKE.finditer(code):
        parent = take.group(1) or take.group(2)
        yield (added_lines.line_of(code, take.start()),
               f'take() of something allocated off {parent}:'
               ' allocate it off NULL, since take() gives it away')
    for offset in wire_takes(code):
        yield (added_lines.line_of(code, offset),
               'take() in the arguments of a wire call:'
               ' the generated marshalling never frees it, so it leaks')


if __name__ == '__main__':
    added_lines.main(PATHSPECS, problems)

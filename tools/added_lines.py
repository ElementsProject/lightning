"""Shared code for the checks which only judge lines a branch adds.

A check built on this complains about new code only, not about what is
already there.  A per-file check is a problems(path, text, added)
generator of (line, complaint), run with:

    if __name__ == '__main__':
        added_lines.main(PATHSPECS, problems)
"""
import re
import subprocess
import sys

# Comments, strings and character constants: none of them hold code.
NOT_CODE = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*' ''', re.S | re.X)

HUNK = re.compile(r'@@ -\S+ \+(\d+)')


def git(*args, stderr=None):
    return subprocess.run(['git', '-c', 'core.quotePath=false'] + list(args),
                          check=True, stdout=subprocess.PIPE, stderr=stderr,
                          text=True).stdout


def added(base, pathspecs):
    """{path: set of line numbers} which the working tree adds since the
    merge base of base and HEAD, in files matching pathspecs."""
    try:
        mergebase = git('merge-base', base, 'HEAD', stderr=subprocess.DEVNULL).strip()
    except subprocess.CalledProcessError:
        sys.exit(f"added-lines: cannot find a merge base with '{base}':"
                 ' set BASE_REF to the branch this work is based on')

    lines = {}
    path = None
    # With -U0 a hunk is only removed and added lines; the +++ header is
    # told apart from an added line by coming before the first hunk.
    header = False
    for text in git('diff', '-U0', '--no-color', '--no-ext-diff', '--no-prefix',
                    mergebase, '--', *pathspecs).splitlines():
        if text.startswith('diff --git '):
            header = True
        elif header and text.startswith('+++ '):
            path = text[4:]
        elif text.startswith('@@ '):
            header = False
            line = int(HUNK.match(text).group(1))
        elif not header and text.startswith('+'):
            lines.setdefault(path, set()).add(line)
            line += 1

    # A file git does not know yet is new in every line.
    for path in git('ls-files', '--others', '--exclude-standard', '--', *pathspecs).splitlines():
        with open(path, errors='replace') as f:
            lines[path] = set(range(1, len(f.read().splitlines()) + 1))
    return lines


def code_only(text):
    """Blank out whatever is not code, keeping every line where it was."""
    return NOT_CODE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), text)


def line_of(text, offset):
    return text.count('\n', 0, offset) + 1


def main(pathspecs, problems):
    """Print each problem on an added line, and fail if there was one."""
    base = sys.argv[1] if len(sys.argv) > 1 else 'master'
    lines = added(base, pathspecs)
    failed = False
    for path in sorted(lines):
        with open(path, errors='replace') as f:
            text = f.read()
        for line, complaint in sorted(set(problems(path, text, lines[path]))):
            if line in lines[path]:
                print(f'{path}:{line}: {complaint}')
                failed = True
    sys.exit(1 if failed else 0)

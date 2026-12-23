#!/usr/bin/env python3
"""Report base64-decoded content that reaches a dynamic-execution sink.

Reads a JS/TS, Python or shell source file on stdin and prints one
`<line>|<text>` per finding. Prints nothing when there is none.

The shape is the one check 2's marker list misses: a payload carried as an
innocent-looking base64 string, decoded at run time and handed to exec(). A
literal `eval(` is flagged already; `exec(Buffer.from(s, 'base64').toString())`
was not, and neither was the two-step form that decodes into a variable first.

Decoding base64 is common and honest (XDR, keys, signatures), and running a
process is too. Only the flow from one to the other is reported: a decode and a
sink in the same statement, or a sink whose arguments name a variable that was
assigned from a decode (directly or through plain re-assignment). That keeps
the check behavioural, with no indicator list, and quiet on ordinary code.
"""
import re
import sys

DECODE = re.compile(
    r"""Buffer\.from\s*\([^;]*?,\s*['"]base64(?:url)?['"]\s*\)"""
    r"|\batob\s*\("
    r"|\b(?:base64\.)?(?:b64decode|urlsafe_b64decode|standard_b64decode|decodebytes)\s*\("
    r"""|codecs\.decode\s*\([^;]*?['"]base64['"]"""
    r"|\bbase64\s+(?:-d|-D|--decode)\b"
    r"|\bopenssl\s+(?:base64|enc\s+-base64)\s+-d\b"
)

SINK = re.compile(
    # JavaScript
    r"(?<![\w.$])(?:eval|Function|execSync|execFileSync|spawnSync|spawn|execFile|exec)\s*\("
    r"|(?:child_process|childProcess|cp)\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\("
    r"""|require\s*\(\s*['"]child_process['"]\s*\)\s*\.\s*\w+\s*\("""
    r"|\bvm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|Script)\s*\("
    r"|\bnew\s+Function\s*\("
    # Python
    r"|(?<![\w.])compile\s*\("
    r"|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*)\s*\("
    r"|\bsubprocess\s*\.\s*\w+\s*\("
    # shell
    r"|\|\s*(?:ba|z|da)?sh\b"
    r"|(?:^|[;&|]\s*|\s)eval\s"
    r"|\b(?:ba|z)?sh\s+-c\b"
    r"|\b(?:source|\.)\s+<\("
)

ASSIGN = re.compile(
    r"^\s*(?:(?:const|let|var|export|local|declare(?:\s+-\w+)?)\s+)?"
    r"([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=(?!=)\s*(.*)$"
)


def statements(text):
    """Yield (line number, text) with shell continuations joined."""
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        start = i
        buf = lines[i]
        while buf.endswith("\\") and i + 1 < len(lines):
            i += 1
            buf = buf[:-1] + " " + lines[i]
        yield start + 1, buf
        i += 1


def mentions(stmt, names):
    for name in names:
        if re.search(r"(?<![\w$])\$?\{?" + re.escape(name) + r"(?![\w$])", stmt):
            return True
    return False


def findings(text):
    stmts = list(statements(text))
    tainted = set()
    changed = True
    while changed:
        changed = False
        for _, stmt in stmts:
            m = ASSIGN.match(stmt)
            if not m or m.group(1) in tainted:
                continue
            rhs = m.group(2)
            if DECODE.search(rhs) or (tainted and mentions(rhs, tainted)):
                tainted.add(m.group(1))
                changed = True

    out = []
    for no, stmt in stmts:
        sink = SINK.search(stmt)
        if not sink:
            continue
        tail = stmt[sink.start():]
        if DECODE.search(stmt) or (tainted and mentions(tail, tainted)):
            out.append((no, stmt.strip()[:130]))
    return out


def main():
    for no, stmt in findings(sys.stdin.read()):
        print("%d|%s" % (no, stmt))


if __name__ == "__main__":
    main()

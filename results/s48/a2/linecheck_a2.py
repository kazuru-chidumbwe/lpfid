#!/usr/bin/env python3
"""S48 L check, addendum A2 version (#line directives of the shipped patch itself are ignored in the text check),
for one file:
  1. the L source without the #line directives fix-patch-lines added equals the P (patched) source;
  2. every line the patch leaves alone keeps, in L, the line number it has in the unpatched source, counting the
     #line directives. Unchanged lines are the context lines and the lines between hunks of GNU `diff -uN O P`, the
     same diff the L patch was made from (mkl.sh), so a repeated line (a blank, a brace) is paired as the patch
     pairs it.
Exit 1 and print the first problem otherwise. usage: linecheck.py <unpatched file> <patched file> <L file>"""
import os, re, subprocess, sys

O, P, L = sys.argv[1:4]
if not O.endswith((".c", ".h")):
    sys.exit(0)


def lines(p):
    return open(p, encoding="latin1").read().split("\n") if os.path.exists(p) else []


o, p, raw = lines(O), lines(P), lines(L)
DIR = re.compile(r"^#line (\d+)$")
text, num, n = [], [], 1
for s in raw:
    m = DIR.match(s)
    if m:
        n = int(m.group(1)); continue
    text.append(s); num.append(n); n += 1
# A2: a shipped patch may carry its own #line directives (RHEL CVE-2026-46176); they are removed from P as well,
# and pmap gives each P line its index among the remaining lines (None for a directive)
pmap, pt = [], []
for s in p:
    pmap.append(None if DIR.match(s) else len(pt))
    if not DIR.match(s):
        pt.append(s)
if text != pt:
    print(f"{L}: code differs from the patched file"); sys.exit(1)
d = subprocess.run(["diff", "-uN", O, P], stdout=subprocess.PIPE, encoding="latin1").stdout.split("\n")  # Python 3.6
H = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
oi = pi = 0                                     # 0-based next unchecked line in O and in P
bad = 0


def same():
    """O line oi and P line pi are the same line: it must carry its O number in L."""
    global oi, pi, bad
    j = pmap[pi]
    if j is not None and num[j] != oi + 1:
        if not bad:
            print(f"{L}: line {oi + 1} numbered {num[j]}")
        bad += 1
    oi += 1; pi += 1


i = 0
while i < len(d):
    m = H.match(d[i])
    if not m:
        i += 1; continue
    os_, oc = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
    while oi < (os_ if oc == 0 else os_ - 1):   # unchanged lines before the hunk
        same()
    i += 1
    while i < len(d) and d[i][:1] in (" ", "-", "+", "\\"):
        c = d[i][:1]
        if c == " ":
            same()
        elif c == "-":
            oi += 1
        elif c == "+":
            pi += 1
        i += 1
while oi < len(o):
    same()
sys.exit(1 if bad else 0)

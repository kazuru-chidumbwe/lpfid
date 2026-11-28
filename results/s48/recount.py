#!/usr/bin/env python3
"""Recompute unified-diff hunk counts after fix-patch-lines added "#line" lines, so GNU patch (with fuzz, as the
reference build used) accepts the patch. usage: recount.py < in.patch > out.patch"""
import re, sys

lines = sys.stdin.read().split("\n")
out, i = [], 0
H = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")
while i < len(lines):
    m = H.match(lines[i])
    if not m:
        out.append(lines[i]); i += 1; continue
    body, j = [], i + 1
    while (j < len(lines) and lines[j][:1] in (" ", "+", "-", "\\") and lines[j] != "-- "
           and not lines[j].startswith(("--- ", "+++ "))):
        body.append(lines[j]); j += 1
    old = sum(1 for b in body if b[:1] in (" ", "-"))
    new = sum(1 for b in body if b[:1] in (" ", "+"))
    out.append(f"@@ -{m.group(1)},{old} +{m.group(2)},{new} @@{m.group(3)}")
    out.extend(body); i = j
sys.stdout.write("\n".join(out))

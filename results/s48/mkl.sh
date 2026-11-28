#!/bin/bash
# S48 L patch: the diff between the unpatched and the patched tree, so every hunk carries the line numbers where the
# patch actually landed (a shipped patch can apply at an offset, and fix-patch-lines takes its #line numbers from the
# hunk headers), then fix-patch-lines and recount.py.
# usage: mkl.sh <orig tree> <patched tree> <fix-patch-lines> <recount.py> <file>... > l.patch
set -u
O=$1; P=$2; FPL=$3; RC=$4; shift 4
for f in "$@"; do diff -uN --label "a/$f" --label "b/$f" "$O/$f" "$P/$f"; done | awk -f "$FPL" | python3 "$RC"

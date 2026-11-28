# S50 tier 2 triage (16 Nov 2026, 23:00 CAT, unattended run)

Source: the build host `~/s50/tier2/` (TIER2-DONE 16 Nov 12:06 UTC), copied here as `tier2-rows.jsonl` and `tier2-STATUS.txt`.
Tier 1 summary: `replay-summary.txt` / `replay-summary.json`. Scripts: `../s50_tier2.py`, `../s50_dropentry.py` (oracle v2.1).

## Rows

| commit | fix | build | module vs v0.9.11 | load | detected by |
|---|---|---|---|---|---|
| c608faf | 6.6/CVE-2025-38349 | ok, 1,345 s, no warning | differs | LOADED_ENABLED | position check (sympos) |
| c608faf | 6.6/CVE-2026-43074 | ok, 687 s, no warning | differs | LOADED_ENABLED | position check (sympos) |
| fe45029 | 6.6/CVE-2026-89784 | ok | same code (see below) | LOADED_ENABLED | none (nothing to detect) |
| fe45029 | 6.12/CVE-2025-71305 | ok | same code | LOADED_ENABLED | none (nothing to detect) |
| fe45029 | 6.6/CVE-2026-45948 | ok | same code | LOADED_ENABLED | none (nothing to detect) |

## c608faf (sympos from readelf order)

The `binding` field of the rows reads DIVERGENT with an empty `binding_divergent` list because the oracle's overall
verdict includes its sympos sub-check. Rerun of oracle v2.1 by hand (the build host `/tmp/orc.sh`): multiset CONSISTENT,
sequence CONSISTENT, sympos DIVERGENT. Findings:
- CVE-2026-43074: `ep_clear_and_put` binds `.klp.sym.vmlinux.pwq_cache,2`, the copy in workqueue.c; reference function in eventpoll.c.
- CVE-2025-38349: `__ep_remove` (and further eventpoll functions) bind the same workqueue copy.
So in the paper's terms: scope passes, binding (relocation multiset and sequence) passes, position check flags. Same
mechanism as the v0.9.10 `pwq_cache` module of Section 5.2; CVE-2025-38349 is a second real fix on which it fires.

## fe45029 (out-of-tree objname keeps dashes): DECISION harmless difference

Reverted change (the build host `~/s50/trees/base` vs `rev-fe45029`, `kpatch-build/kpatch-build` line 1417): the one line
`KOBJFILE_NAME="${KOBJFILE_NAME//-/_}"` inside `if [[ -n $OOT_MODULE ]]`. The defect can only fire with `--oot-module`
and a module file name containing a dash. All five panel fixes are in-tree; the three that built patch vmlinux or
in-tree modules, so the reverted line is never executed.

Evidence that the modules carry the same code (the build host `/tmp/kd`, script `/tmp/kodiff.sh`), for all three rows:
- section list (name, type, size): identical;
- `objdump -d` disassembly: identical (only the file-name header line differs);
- relocations (`readelf -r`, type and symbol): identical;
- klp object name: `vmlinux` in both for CVE-2026-45948;
- strings: differ only in four DWARF build paths, `/opt/atlas/s12/work/w0/...` (tier 2, worker 0) versus `w1` or `w2`
  (the S12 reference build ran on another worker), which also changes the GNU build ID and hence the sha256.
The `scope_extra` list on CVE-2026-45948 (six ext4 functions) is identical on the defective and the reference module,
so it is a property of the fix, not of the defect.

Which check would catch fe45029 if it fired: none of the three compares the klp object name with the target module's
name, so a dashed out-of-tree module would leave every function unpatched while the patch reports enabled. Not tested
(no out-of-tree fixture in the panel; stop rule). Stated in the paper only as "cannot fire on in-tree fixes".

## Jump-table cell ([verify] in tbl:realfaults)

Oracle v2.1 on `/opt/atlas/s12/results/klp-gcc-13/6.19/CVE-2026-31525/build/lp2026_31525.ko` against its patched
objects: DIVERGENT on `___bpf_prog_run` (n 399 / 399; only in module `32S:jumptable.N`, `32S:sec:.rodata+0x40`). So the
binding check flags the jump-table module. On klp-build output the binding check also alarms on faithful modules (5 of
14 RHEL 10), so this flag carries less weight, as Section 5.4 already says.

## Tier 1 totals (34 x86-64 defects on 131 fixes, R0 131 of 131)

- 20 pairs NA on every fix (tool before v0.9.7 cannot read 6.x objects).
- 12 give SAME output on every fix they can read: reverts 0f0294a, 19baa5b, 4d8c810, 846db25, aea2cb9, c6d0b54, df75656,
  fe45029; pairs 6571f2a, b3b28df, 901445a (SAME 41, NA 90), f0e3da3 (SAME 2, NA 129).
- 1 LOUD (stops the build): 1b5a17f on 8 fixes (6.1).
- 1 DIFF: c608faf on 2 fixes (above).
G4: v0.9.10 DIFF on 3 (the two c608faf fixes and 6.12/CVE-2025-38643), LOUD 1, SAME 127; oe-0.9.9-19 DIFF on all 131.

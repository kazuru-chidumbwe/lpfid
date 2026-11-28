# S49: The scope rule on real fixes, and the openEuler AArch64 hotpatches (pre-registration, 7 Nov 2026)

Committed before any S49 object is compiled. The S48 tool (with addenda A2 and A3) exists and is frozen; no S49 driver
has run on any fix.

## Why

S48 found one shipped scope fault (openEuler, CVE-2025-21727) and traced it to kpatch's child rule. Three questions
remain open in the manuscript:

1. How often does a real kernel fix meet the rule's precondition, i.e. change a `.part` clone that has its own ftrace
   entry while its parent stays the same? (Only clone counts in kernel images are reported now.)
2. Do the generators omit changed functions on the study's own real-fix modules (kpatch-build v0.9.11 on 6.1, 6.6,
   6.12; klp-build on 6.19)? Section 9.3 says klp-build's handling of such clones is not tested.
3. Are the openEuler AArch64 hotpatches complete? S48 judged x86-64 only. [One sentence about a vendor's unreleased
   candidate build is removed from the public copy.]

## Part A: scope of the real-fix modules

Subjects: every module built in the study from a drawn real fix, unmodified.

- kpatch-build v0.9.11, gcc 13.3.0: the 150 drawn fixes of 6.1.119, 6.6.47, 6.12.51 (`/opt/atlas/s12/results/
  v0.9.11-gcc-13/<branch>/<cve>`), 123 with a module.
- klp-build on Linux 6.19: the S11 sample (`results/klp-gcc-13/6.19/<cve>`, 34 modules) and the 40 further fixes
  (`s11-heldout/stock/<cve>`, 36 modules), as built by the stock 6.19 tool.

Recipe (per fix, the build host): a base tree per pin made as S12 made its worker trees (full copy of the pin tree, then
every file of the release tarball restored by checksum, verified by a dry run that must show no difference). Per fix a
hard-link copy of the base; the fix (`git show` of the stable commit, the same `fix.patch` the module was built from)
is applied with `patch -p1 --fuzz=2`; O, P and L of every touched object are compiled exactly as S48 does (`make`,
the pin's config, gcc 13.3.0 via the S12 `gccbin-gcc-13` path, KCFLAGS="-ffunction-sections -fdata-sections"; L from
`mkl.sh` + fix-patch-lines + `recount.py`, checked by `linecheck_a3.py`). Before each compile the target `.o`, its
`.cmd` and `.d` are removed in the copy, so nothing is written through a hard link. Touched objects: each changed
`.c` (all pool fixes change only `.c` files, funnel step 3).

Scoring: `scope_diff_a2.py` (frozen A2 tool) on module, O, L, P, patch. Controls as S48: C1 (one object compiled
twice), C2 (P equals kpatch-build's own patched object, per replaced function; kpatch modules only, klp-build keeps
no per-object reference), C3 (F_Δ on P against kpatch-build's "changed function" log lines, kpatch modules), C4 (drop
one F_M entry, must be MISSING).

Report: per generator and branch, SCOPE_COMPLETE / SCOPE_CANDIDATE / REFBUILD_FAIL; every CANDIDATE gets a root-cause
record as in S48.

## Part B: the precondition in the eligible pools

Subjects: every fix of the eligible pool and of the over-cap pool of each pin, from the S12/S11 selection of
`vulns.git` commit e65245d8 (`/opt/atlas/s12/out/<branch>/candidates.tsv`, rows with an empty failed step or failed
step 7): 6.1 (657), 6.6, 6.12 and 6.19, every row, no draw.

Recipe: as Part A, O and L only (no P compile; P is only the tree L is derived from).

Classification (`precond.py`, which imports the frozen `scope_diff_a2.py` for object tables, names and the ftrace
test, and applies its `.cold` rule): for each changed function (O vs L) whose normalised name ends in `.part.N`:

- PRECOND: the clone has an ftrace entry in O, its parent (the name without the last `.part.N`) is a function in O,
  and the parent is not changed. kpatch's rule writes no patch entry for such a clone.
- WITH_PARENT: the parent changed too (the parent is replaced, and calls reach the new clone through it).
- NO_ENTRY: the clone has no ftrace entry (kpatch marks the parent changed).
- NO_PARENT: no parent function in O.

Fix verdict: PRECOND if any clone is PRECOND; else CLONE_SAFE if any changed clone; else NO_CLONE; OBJ_FAIL / PATCH_FAIL
/ L_LINES_BAD when an object, the patch or the line check fails (kept in the denominator).

Report: per branch and pooled, fixes with PRECOND over fixes judged, Wilson 95%; the same per drawn sample.

Confirmation: every PRECOND fix outside the drawn samples (cap 40 per generator, seeded draw `random.Random(
0xe65245d8 + 49)` if more) is built with kpatch-build v0.9.11 (6.1, 6.6, 6.12, by `s12build.py`'s command line) or
klp-build (6.19, by the S11 command line), and its module scored as in Part A. Prediction from the rule: kpatch
modules leave the clone out (CANDIDATE, or an empty function table if the clone is the only change). klp-build has
no such rule in its source; the result is reported either way. A PRECOND fix inside the samples is confirmed by its
Part A verdict.

## Part C: openEuler AArch64 and the first faulty SP4 release

C-1. The seven AArch64 units of S40 (`lab/s40/s40_units.txt`), plus `kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-6`
AArch64 if it is not among them, scored like the S48 x86-64 units. Compiles run in arm64 openEuler containers built
from the S40 Dockerfiles with the same OS-repository compiler (qemu-user emulation on the build host; the Graviton host of
S40 no longer exists). The recipe is `s48_oe_one.sh` unchanged.

Tool variant `scope_diff_s49.py`: `scope_diff_a2.py` plus AArch64 support, nothing else: (1) relocation field widths
for AArch64 data types (R_AARCH64_ABS64 8 bytes, others 4); (2) ftrace entry on AArch64 = a `bl _mcount` relocation
in the first 16 bytes (4.19, `-pg`) or an entry of `__patchable_function_entries` that points into the first 8 bytes
of the function (5.10 and 6.6, `-fpatchable-function-entry`). Regression control before any C-1 scoring: the variant
must give byte-identical JSON to the frozen A2 tool on every S48 x86-64 openEuler and RHEL output.

C-2. The x86-64 22.03-SP4 hotpatches ACC-1-1 to ACC-1-5, scored with the frozen A2 tool, to find the first release
that carries the CVE-2025-21727 omission.

## Freeze

The S49 drivers (`s49_base.sh`, `s49_one.sh`, `precond.py`, `s49_run.py`, `scope_diff_s49.py`) are smoke-tested on
three fixes per pin that are NOT in the drawn samples and NOT in Part B's PRECOND results' confirmation set (the smoke
outputs are discarded and rebuilt by the run), then frozen by sha256 in an addendum before the run. Any change after
the freeze is a dated addendum, and results are reported with and without it.

## What goes in the paper

Part B's rate as the answer to "how often", Part A as the generator result on real fixes (and, for klp-build, the
answer to the open point in 9.3), Part C as openEuler AArch64 rows in the scope table and the first-faulty release in
7.1. A null result is reported as such.

## Addendum 8 Nov 2026 (before the freeze; no S49 result existed)

1. Part C regression control. The frozen A2 tool is not byte-stable on its own: it emits the `data_added` and
   `data_printk_index` keys in set order (`do.keys() & dl.keys()`), so four runs on one S48 output gave two hashes
   with equal parsed JSON. This was the whole cause of the 17/24 result. The control now runs both tools with
   `PYTHONHASHSEED=0` (byte test), plus a canonical sorted comparison and a repeat of the A2 tool. Neither tool
   changed. Result (`results/s49/regress.sh`, the build host `~/s49/regress.out`): byte 24/24, canonical 24/24, A2 repeat
   stable 24/24. C-1 may run. Verdicts never depended on that order (`d_delta` is sorted before output).
2. Driver faults found by the smoke gate, fixed before the freeze. (a) `s49_run.py` could not read `candidates.tsv`
   (3.4 MB `files` field on two merge-sized commits); `csv.field_size_limit` raised. (b) The smoke-list helper in
   `chain.sh` had a Python syntax error, so the 7 Nov smoke list was empty and the gate passed with no fix checked;
   the gate now requires 12 smoke fixes, 12 Part B rows, no traceback and no runner ERROR. (c) In the hard-linked
   work trees the objtool build (which records absolute paths) always rebuilds and wrote `.cmd`/`.d` files back
   into the shared bases. Each work tree now gets an unlinked copy of `tools/` (logged TOOLS_REBUILD, same for O, P
   and L of a fix); every base gets a content manifest at build time, and `basecheck.sh` must pass after the smoke
   (gate) and after the run. The four bases were discarded and rebuilt. Attempts archived on the build host as
   `~/s49/invalid-20261107-csvlimit`, `invalid-20261108-heredoc`, `invalid-20261108-sharedtools`, `invalid-20261108-compilerc`,
   `invalid-20261108-kernelrelease`.
   (d) A trailing `[ -n "$x" ] && say` made `compile()` return 1 when nothing extra was built (every fix OBJ_FAIL).
   (e) The 6.1 and 6.6 pins are git checkouts with CONFIG_LOCALVERSION_AUTO=y, so applying a patch made
   setlocalversion add a dirty suffix and regenerate `kernel.release` and `utsrelease.h` in the L tree. Work trees now
   drop their `.git`; the release string stays the base's (6.1.119, 6.6.47). Bases passed basecheck in both runs.

## Addendum 9 Nov 2026 (before the freeze; no S49 result existed)

f. The smoke attempt of 8 Nov (16:22 UTC) stopped at the gate: `basecheck.sh` found `.git/index` changed in the 6.1 and
   6.6 bases, and no other file. Both index files were rewritten at 16:21:49 and 16:21:55 UTC, before that smoke run
   started, while fault (e) was being diagnosed; a git command run in a base refreshes the index stat cache without
   changing any tracked file. The other 88,921 (6.1) and 92,280 (6.6) manifest entries, including every git object,
   matched. Work trees drop `.git` before any build (item e), so the index never reaches a compile. `basecheck.sh` now
   checks every manifest entry outside `./.git/`; nothing else changed. The attempt is archived on the build host as
   `~/s49/invalid-20261108-gitindex`, and the chain reruns from smoke on the unchanged bases.

## Addendum 10 Nov 2026 (after the Part A/B run; Part C and the confirmation had not run)

The full run finished 10 Nov 08:38 UTC: 237 Part A rows, 2,445 Part B rows, frozen files unchanged (11 of 11 OK
after the run), all four bases pass basecheck after the run. Item f's archive is named
`~/s49/invalid-20261108-basecheck-gitindex` on the build host.

g. Drivers for the steps the plan names but the chain did not run. (1) Confirmation: `results/s49/s49_confirm.py` imports
   `s12build.build()` and `s11klp.build()` from `/opt/atlas/s12` unchanged and redirects only their output roots and
   log to `~/s49/confirm`; scoring is the frozen `s49_run.one()` with that home. 11 PRECOND rows are outside the
   samples (9 kpatch, 2 klp-build), under the cap of 40, so no draw. (2) Part C: `results/s49/s49_partc.sh`, two lanes.
   The C-1 scorer is `s48_score_a2.py` with `scope_diff_a2` replaced by `scope_diff_s49` and nothing else; both lanes
   run with `PYTHONHASHSEED=0` and check the S48 recipe files against the S48 freeze first. S40 kept no
   22.03-SP1 Dockerfile; the S40 Dockerfiles differ only in their FROM line, so the SP1 arm64 image is built from the
   SP2 file with the SP1 base. The S40 AArch64 reference objects were on the Graviton host, and C-2's ACC-1-1 to
   ACC-1-5 were never built as references, so C2 reports "no reference dir" in Part C; C1 and C4 run.
h. Checker artifact found in Part A (klp-build, 6.19), reported with and without the correction. Three candidates
   (CVE-2025-71295, CVE-2026-31571, CVE-2026-45847; 8, 3 and 50 MISSING functions) are fixes that add or remove a WARN
   site. Each later `__bug_table` entry moves by 16 bytes, so every function with a later WARN refers to a different
   offset of `__bug_table` while its bytes are identical. `results/s49/bugtab.py` checks every MISSING function of these
   rows: in 61 of 61 the only differences are references to `__bug_table` entries whose content (bytes with
   relocation fields zeroed, and relocation targets) is identical in O and L. With the correction (a function whose
   only differences are such references is unchanged) the three rows are complete.
i. Root-cause record for the fourth klp-build candidate, CVE-2026-31525 (`data_unhandled` = {`jumptable.N`}). The fix
   changes the signed DIV and MOD handlers of the BPF interpreter `___bpf_prog_run`, which are reached only through
   the computed-goto table `jumptable`. klp-build's `objtool klp diff` refers every static local of a changed function
   to the original kernel's copy except a fixed name list (`is_uncorrelated_static_local`: `__already_done`,
   `__func__`, `__key`, `__warned`, `_entry`, `_entry_ptr`, `_rs`, `descriptor`, `CSWTCH`, and `.data.once`), in 6.19
   and still in 7.2. The module's `___bpf_prog_run` dispatches through `.klp.sym.vmlinux.jumptable.12`
   (`R_X86_64_32S` at +0x40), whose entries point into the original function. The 6.19 pin has no BPF JIT, so every
   BPF program runs in the interpreter. Prediction: with the module loaded, the fixed handlers never run.
   Running-kernel check (`results/s49/rbpf/`, the build host, KVM, the 6.19 pin bzImage): a helper module builds a three
   instruction program (`r0 = S32_MIN; r0 s/= 2` as ALU32 DIV K with off 1; exit), selects the interpreter and prints
   the result. Unfixed code gives 0x40000000 (abs of S32_MIN sign-extends), fixed code 0xC0000000. Boot 1: helper
   unpatched, then with the S11 module loaded and its transition complete. Boot 2 (control for the test's
   sensitivity): the same with a module built by the same klp-build command from the same fix, in a worker tree whose
   `klp-diff.c` adds `jumptable` to that list (tree restored to the tarball afterwards). Pass condition for the record:
   unpatched 0x40000000; S11 module 0x40000000 (fault confirmed) or 0xC0000000 (no fault); control 0xC0000000, else
   the check is inconclusive and the record says so.

## Addendum 10 Nov 2026, afternoon (after C-1's first unit and openEuler's response 3)

j. Stale-binding check (not pre-registered; reported as an added analysis). The scope tool scored the AArch64 build
   of 22.03-SP4 ACC-1-6 complete, while openEuler reported that its fix is not in effect. Cause: the module replaces
   `padata_free_shell` and carries the fixed `padata_free_shell.part.0`, but binds the call to the original kernel's
   unpatched clone. Neither check sees this (scope: the clone counts as covered by its parent; binding: same name).
   `results/s49/stale_bind.py` flags a `.klp.rela` relocation to `.klp.sym.<obj>.<name>` when the module defines `<name>`
   and does not patch it (calls to patched originals are redirected by livepatch). Run over every module on Testbed
   B before any other result of it was read; it is repeated on C-1's outputs when that lane finishes.
k. C-1 unit list: the v1 lane read `~/s40/s40_units.txt` on the build host, which holds only two 24.03 x86-64 rows, and
   scored only the added SP4 ACC-1-6 unit; v2 (`s49_partc_v2.sh`) reads the deployed copy of `lab/s40/s40_units.txt`.

## Addendum 11 Nov 2026, night (after the confirmation was scored; before any confirmation module was loaded)

l. Load check of the confirmation modules. The 8 kpatch-build v0.9.11 modules of the confirmation set are loaded on
   their pin kernels under KVM on the build host by the protocol of the 8 Oct load check (`lab/s12/load-check.sh`: busybox
   initramfs holding only the module, insmod, up to 60 s for enabled=1 and transition=0; outcomes LOADED_ENABLED,
   LOAD_FAIL, NOT_ENABLED, TIMEOUT, BOOT_FAIL). Driver `results/s49/s49_loadcheck.sh`, output `~/s49/loadcheck`. The run
   also records the functions the kernel lists under `/sys/kernel/livepatch`. Rig control: the 6.1 CVE-2026-89983
   module of the drawn sample, LOADED_ENABLED on the runtime host on 8 Oct, must be LOADED_ENABLED here, else the run
   is invalid. Prediction: every module is LOADED_ENABLED and no listed function is the changed clone. Any other
   outcome is reported as it is.
m. Injected-fault test of the stale-binding check (j). Operator `stalebind`: in an unmodified module, a call
   relocation from a function the module replaces to a function the module itself carries and does not replace is
   rewritten to a livepatch relocation naming the kernel's copy of that function (`.klp.sym.<obj>.<name>,<pos>` in
   `.klp.rela.<obj>.<section>`), the form of the openEuler AArch64 fault. Sites are enumerated before any is scored;
   up to ten per module, seeded per module as for the other operators. Scored by `stale_bind.py` unchanged. Reported:
   eligible modules and sites, detection, and the alarms of the same check on the unmodified parents (already
   measured: 2 of 4,411).

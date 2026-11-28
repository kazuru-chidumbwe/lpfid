# S48: Scope of shipped livepatch modules (pre-registration, 30 Oct 2026)

Committed before any scope comparison is run on any module, and before the tool below exists in final form. No
unpatched object has been compiled for any shipped package.

## Question

Fidelity condition 1 (Section 4.1): does each shipped module declare as a replacement every function whose compiled
code its fix changes, F_Δ ⊆ F_M? The binding verdicts of Section 7.4 do not establish this.

## Subjects

x86-64 only, where every reference was built with the module's own compiler release (AArch64 references were built
on a host that no longer exists; stated as a limit).

- Design set (rules may be set here): the Amazon Linux 2023 x86-64 design draw (S26), 30 packages, 164 modules.
- Evaluation set (tool frozen before any of it is compiled): Amazon x86-64 held-out draw (S43, 26 packages,
  110 modules) and census (S44, 56 packages, 232 modules); RHEL 10 (S47, 14 modules); openEuler x86-64 (S40, 7
  modules); OpenAnolis 7.7 (S34, 38 modules).

Every module of these sets stays in the denominator; a module whose objects cannot be compiled is REFBUILD_FAIL.

## Recipe

Per kernel, the source tree each study already used (Amazon: the kernel source RPM named by the livepatch source RPM,
`rpmbuild -bp`, the configuration kpatch-build used for that kernel; RHEL: the S47 prepared tree; openEuler and
OpenAnolis: the S40 and S34 trees and compilers). In the prepared tree, every touched object is compiled with the
kernel's own `make`, the kernel's compiler release, and KCFLAGS="-ffunction-sections -fdata-sections", three times:

- O: unpatched.
- P: with the package's patch(es), applied with `patch -p1` in package order.
- L: with the same patch(es) after `scripts/livepatch/fix-patch-lines` (Linux 6.19 / RHEL 10 tree, sha256
  cdee7bc2f54b9f78), which inserts `#line` directives so unchanged lines keep their original `__LINE__`. Both
  generators exclude line-number-only changes (klp-build by this script, kpatch by its line-macro rule), so F_Δ is
  computed on L.

Touched objects: each `.c` the patch changes, or the objects that `#include` it (S47 A3 rule). A patch that changes a
header: a header outside `include/` and `arch/*/include/` adds every `.c` that includes it by a quoted include in the
same directory (transitively); a header under `include/` or `arch/*/include/` makes the module PARTIAL_HEADER, reported
and kept in the denominator, because enumerating its includers needs a full build.

## Comparison (tool `results/s48/scope_diff.py`, frozen by sha256 at the end of the design phase)

Per function symbol defined in O or L (STT_FUNC, size > 0), name normalised for compiler clone suffixes
(`.constprop.N`, `.isra.N`, `.part.N`, `.cold`, `.localalias`). Content = the function's bytes with every relocation
field zeroed, plus its relocations in offset order as (offset, type, target, effective addend); target = symbol name
(normalised), the string text for a reference into a string section, or the covering symbol plus offset in a data
section. Functions present in both and different form F_Δ; L-only functions are NEW (carried, not replaced); O-only
are GONE. Data objects (STT_OBJECT) are compared the same way; changed existing data is D_Δ.

F_M: the functions the module names as replacements: the function symbols referenced from `.rela.kpatch.funcs`
(kpatch, openEuler, OpenAnolis) or `.rela__klp_funcs` (klp-build), normalised as above.

Per module: MISSING = F_Δ \ F_M, EXTRA = F_M \ (F_Δ ∪ NEW).

Mechanical classes for each MISSING function: INIT (in an init section in O), NOTRACE (no ftrace entry in O, so not
patchable), IGNORED (the patch names it in a generator ignore macro), otherwise CANDIDATE. Each CANDIDATE gets a hunk
trace from the DWARF line table of P: TRACED if any of its instructions (including inlined code) maps to a line inside
a patch hunk's new-side range, else UNTRACED (a code-generation side effect of the change). Each changed data object
is reported with whether the module has callbacks or shadow-variable use (eligibility check, Section 5.4).

Module verdict: SCOPE_COMPLETE (no CANDIDATE, no changed data object without callbacks or shadow variables),
SCOPE_CANDIDATE (otherwise), PARTIAL_HEADER, REFBUILD_FAIL. Every CANDIDATE and changed data object gets a written
root-cause record. A scope fault is reported when the record shows a TRACED function, or changed data, whose change
is not in effect in the patched kernel; anything else is reported with its cause, never dropped.

## Controls

- C1 determinism: one O object per kernel compiled twice gives an identical function table.
- C2 reference equivalence: for every function the module replaces, P equals the reference object the binding verdict
  of Section 7.4 used. For Amazon this tests whether the kpatch-build-run reference (Section 5.2.3) equals a plain
  compile; a difference is reported per function.
- C3 independent diff: on Amazon (all sets), F_Δ computed on P (not L) is compared with the "changed function" list
  in kpatch-build's log of the same reference build; agreement and every disagreement are reported.
- C4 sensitivity: for each module with |F_M| ≥ 2, the tool run with one replaced function removed from F_M must
  report it MISSING (checks the F_M parsing, not the diff).

## Design phase and freeze

The design set is run first. Normalisations and the clone-suffix list may change during it; each change is listed.
At its end the tool's sha256 is committed here as an addendum, before any evaluation-set object is compiled. A change
after the freeze is a dated addendum, and evaluation results are then reported with and without it.

## Reporting

Per distribution and set: modules, SCOPE_COMPLETE / SCOPE_CANDIDATE / PARTIAL_HEADER / REFBUILD_FAIL; |F_Δ|, |F_M|,
MISSING by class, EXTRA; C1 to C4. Wilson 95% interval on modules and on distinct fixes for scope faults.

## Addendum A1: design result and freeze (30 Oct 2026, 22:16 UTC)

Design set (30 Amazon packages, 168 module rows): 158 SCOPE_COMPLETE, 6 NO_MODULE, 2 PARTIAL_HEADER (CVE-2025-39677,
`include/net/sch_generic.h`), 2 SCOPE_CANDIDATE. C4 162/162; C2 no difference in any compared function.

The two candidates were CVE-2025-21753 (btrfs, kernels 6.1.127 and 6.1.128): four `transaction.o` functions besides
`join_transaction` differed only in the `__LINE__` constant passed to the btrfs abort reporter (1994 in O, 2017 in L).
Root cause in the recipe: the shipped patch applies 23 lines earlier in the Amazon tree than its hunk headers say, and
fix-patch-lines takes its `#line` numbers from the hunk headers, so every line after the hunk was renumbered by +23.
The shipped module (F_M = {join_transaction}) was right.

Changes made in the design phase:

- L is built from the diff between the unpatched and the patched tree (`mkl.sh`: `diff -uN` per changed file, then
  fix-patch-lines and `recount.py`), so the `#line` numbers are those of where the patch landed. This applies to all
  four recipes.
- New check `linecheck.py` per changed file: the L source without `#line` lines equals the P source, and every line
  outside the hunks of the same `diff -uN` keeps its O line number. A failure records L_LINES_BAD (REFBUILD_FAIL).
  Tested to pass the correct file and to fail a shifted `#line`, changed code, and a 23-line hunk offset.
- C1 compiles the first O object that was built (it had taken the first touched object, which on four packages was an
  arm64-only file, so C1 compared nothing there).
- C3 added to the scorer: on Amazon, F_Δ computed on P against the "changed function" lines of kpatch-build's log
  (`kpatch-<patch>.log` beside the reference objects of S43 and S44).
- OpenAnolis container: Python 3.6 and diffutils from the Anolis 8 repositories, unpacked into `/opt/s48py` (container
  only; the gcc 4.8.5-44 chroot that compiles is unchanged).
- openEuler: the binding verdict's builds (OS-repository gcc images for 4.19 and 5.10, the release image for 24.03),
  every shipped patch applied.

With the change, CVE-2025-21753 is SCOPE_COMPLETE in both kernels (F_Δ = F_M = {join_transaction}).

Recipe smoke test before the freeze, one package per distribution: Amazon kernel-livepatch-6.1.128-136.201 (design
set, scored, 3/3 SCOPE_COMPLETE); openEuler 24.03 ACC-1-7 (outside the evaluation set); RHEL 6_12_0-211_16_1-1-1 and
OpenAnolis kernel-hotfix-16349694-4.19.91-27.1 (evaluation packages, no other packages exist: build status only, not
scored; outputs moved aside and both rebuilt with the frozen tool). Two earlier smoke rounds failed on the check itself
(a blank line paired differently from the patch; a Python 3.7 call in the 3.6 container) and were fixed before this
round. The run starts only when every smoke build ends with an L object and no status record.

Frozen tool (sha256, LF):

| file | sha256 |
|---|---|
| scope_diff.py | 12a99e69fcfc3156c0644d9f62e4c5d3f803292bdda815da9657a1ae725c8674 |
| s48_score.py | 07bd1f17d21db90457852219e7783336cdc3127e805a65d6ae9a68029f8a4583 |
| recount.py | ea9b05cb8a901d0ec0c4a22ee9fd188bc07d3a3b4460687682d759adc36872f5 |
| mkl.sh | 22aaedd5f9b71337c46d59c1479cc5972a78d9af928fdb8cf15581cb6c21c620 |
| linecheck.py | 4870d3501ba7c7edf0f94ce43f602a36eb3380d961dd541880dde70377309e62 |
| s48_amzn_one.sh | 837436f8cb8806bc5a3d83e55755aaa3e9afa43f0931b9df4d5694218f838b5d |
| s48_rhel_one.sh | 101e44421088d641d9e953c2bb9b8b3efc966620815e003341779390870b354a |
| s48_oe_one.sh | 2fa8a08ca3157df51cf5d80a991d1ea7b205f4607b7455c61ce370e4f72dcab1 |
| s48_anolis_one.sh | 419ff33098860b268a64ada8452ac02cea466d403a184a5f3d1cdd8ffcdde8e2 |
| s48_run_amzn.sh | 1ea4b4806a3e4e6f0ca2d79c9a4aa6ab56f4e6069a0c698a80f05d948acdf395 |
| s48_run_single.sh | c8d548d72f60b2efb6ba1e2d386c2000b81e1f8c87867f04f2dd16123f971322 |
| fix-patch-lines | cdee7bc2f54b9f78d58ab5c5f902d2982f4a1289bc930783faf1d08c4efc8d30 |

Evaluation launched 22:16 UTC by `s48_overnight.sh`: Amazon held-out then census, beside RHEL, openEuler, OpenAnolis.
The orchestrator checks the hashes again at the end of the run.

## Addendum A2: two corrections after the freeze (31 Oct 2026, 07:30 UTC)

Made after the RHEL, openEuler, OpenAnolis and Amazon held-out sets had finished and while the census ran. The frozen
files are unchanged (`sha256sum -c FREEZE.sha256` passes); the corrected files are separate copies in `results/s48/a2/`,
and every result is reported with the frozen tool and with A2.

1. Data comparison (`scope_diff_a2.py`). The frozen tool compares all data objects sharing a normalised name as one
   sorted group, so a patch that adds a printk site (new `_entry`, `_entry_ptr`, `_rs` statics) or a static-call
   address entry makes the group differ although no existing object changed. A2 compares the group member by member:
   a group whose O members all appear unchanged in L is reported as `data_added`, not changed data. Changed printk
   index records (objects a relocation of `.printk_index` points at; read only through debugfs) are reported as
   `data_printk_index`, not changed data. Everything else is unchanged.
2. Line check (`linecheck_a2.py`). A shipped patch may carry its own `#line` directives (RHEL CVE-2026-46176,
   `drivers/infiniband/hw/mlx5/main.c`, `#line 3124`). The frozen check removed every `#line` line from L before
   comparing it with P, including the patch's own, so the text never matched (L_LINES_BAD on RHEL 2-10 and 2-11). A2
   removes `#line` lines from P as well and checks numbering on the remaining lines. Tested: the real file passes;
   a shifted directive, a code change and a file without directives fail. Identical to the frozen check on files
   without such directives. RHEL 2-10 and 2-11 rebuilt with it into separate outputs (`/work/s48-a2`).

| set | frozen tool | A2 |
|---|---|---|
| Amazon held-out (119) | 107 complete, 3 header, 4 build fail, 5 no module | same |
| RHEL 10 (14) | 4 complete, 8 candidate, 2 L_LINES_BAD | 14 complete |
| openEuler (7) | 5 complete, 1 candidate, 1 header | same |
| OpenAnolis (39) | 39 complete | same |
| Amazon census (256) | 215 complete, 7 header, 23 build fail (18 MISSING_SOURCES, 5 L_LINES_BAD), 11 no module | same (A3 below) |

No frozen-tool candidate was added or removed except the eight RHEL data candidates, all of whose changed data is
listed in `results/s48/S48-INTERIM-2026-10-31.md` R1.

| file | sha256 |
|---|---|
| a2/scope_diff_a2.py | a2901104724d770a6a80e763164504a752ba728adb2e9dd4adcd4b711e4948c9 |
| a2/s48_score_a2.py | 81f6de7d33cd946f8209bf057f7b1fa2d6fab3efbf3cb3d2aa4e12ebb74e7173 |
| a2/linecheck_a2.py | dc0a82a7c3f7723db9ba6dddc83335920cac07852f7d9aa6dae35f934be18d85 |
| a2/s48_rhel_one_a2.sh | dab50b29c765baa04801045a8ab663e2546ab6ace85402b991482b9237cf8673 |

## Addendum A3: line check at end of file (31 Oct 2026, 11:10 UTC)

Made after the census finished (09:52 UTC, "tool unchanged during the run"; `sha256sum -c FREEZE.sha256` still passes,
12 of 12). The frozen line check (and A2's) splits a file on newlines, so a file ending in a newline gives an empty
last element, which the check treats as a line. Amazon CVE-2023-5717 appends a kpatch callback block at the end of
`kernel/events/core.c`; that element (O "line" 13709) was paired with the one after the appended block in L, which
no `#line` follows, and five census packages failed L_LINES_BAD (6.1.49-69.116, 6.1.49-70.116, 6.1.52-71.125,
6.1.55-75.123, 6.1.59-84.139). No other patch in any set appends at end of file.

`linecheck_a3.py` is `linecheck_a2.py` with that empty element dropped. Tested on a synthetic end-of-file append:
the frozen check fails the correct L, A3 passes it, and both fail a shifted `#line` and a code change. The five
packages were rebuilt in a separate workspace (`~/s48/a3amzn`) with copies of the frozen recipe files whose only
difference is the line-check path (checked by the driver), and scored with the frozen scorer and with A2's.

| set | frozen tool | with A2 and A3 |
|---|---|---|
| Amazon census (256) | 215 complete, 7 header, 23 build fail, 11 no module | 220 complete, 7 header, 18 build fail (all MISSING_SOURCES), 11 no module |

All 27 module rows of the five packages are SCOPE_COMPLETE under both scorers (the two result files are identical);
the 22 rows that had been scored in the run come out the same; the five CVE-2023-5717 rows have C2 6 of 6 equal and
C4 passing.

| file | sha256 |
|---|---|
| a3/linecheck_a3.py | da6ebbc570f401759600678bba014b0de658da5a1bfac31cd832da20a2bf9aaa |
| a3/s48_a3_amzn.sh | 26f81818b96cb6c1c4da65efa2cc4477dc1dea393563e846fec98b6bbf32abc2 |
| a3/final_tally.py | 379572b93ab9364216d6f9455de13448618ded7dcd86f5e6f01fdfb133160644 |

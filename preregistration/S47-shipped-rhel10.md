# S47: Red Hat Enterprise Linux 10 kpatch-patch modules (pre-registration, 30 Oct 2026)

Committed after the frame was listed and before any S47 package (binary or source) is downloaded.

## Why RHEL 10

RHEL publishes `kpatch-patch` modules with their source RPMs and the kernel debuginfo, and builds them with
kpatch-build, so the census pipeline applies. RHEL 10 ships kernel 6.12 built with gcc 14, the combination under which
symbol-table order and kallsyms order can differ for duplicated local symbols, which produced the one silent generator
fault seen with nothing injected (Section 7.3, `pwq_cache`). That reason is stated here, before any result.

## Frame

Registered RHEL 10 container `rhel10-builder` on Testbed B (developer subscription; BaseOS and AppStream, with their
source and debug repositories), queried 30 Oct 2026: every x86-64 `kpatch-patch-*` release
(`lab/s47/frame-rhel10-x86_64-2026-10-30.txt`). Two kernels, 16 releases:

- kpatch-patch-6_12_0-211_16_1: 0-0, 1-1 to 1-9, 2-10, 2-11 (12 releases)
- kpatch-patch-6_12_0-211_49_1: 0-0, 1-1, 2-2, 2-3 (4 releases)

All 16 are scored, so there is no draw. Each release is one cumulative module, and earlier releases remain installed on
systems that have not updated, so each counts as a shipped module. A release that holds no module (expected for 0-0)
stays in the denominator as "ships no module". RHEL 9, Extended Update Support streams and other architectures are out
of scope and are not added after the results are seen.

## Pipeline

- Reference: the kernel source RPM of the exact kernel, the patches in the release's own source RPM applied in spec
  order, RHEL's kernel configuration for that build (`configs/kernel-*-x86_64-rhel.config` in the kernel SRPM, checked
  against the `vmlinux` banner), and the gcc release named in the module's `.comment` section. Only the objects the
  patches touch are compiled. One kernel tree per kernel is prepared once and reused across its releases.
- The recipe is new (RHEL packaging differs from Amazon's) and is developed on the first release with a module; it is
  then fixed for the rest. Its first-release pilot is reported with the others.
- Scoring: census oracle v2.1 (sha256 6d63c19d...) with `--vmlinux` from `kernel-debuginfo` of the exact kernel
  (position check), operators v2.1 (f90337f3...), and the immediate check in the S44 A4 setting.

## Outcomes

- Primary: unmodified-module binding verdict per release and per patched function.
- Any alarm on an unmodified module is resolved with the S45 address check and root-caused before it is called a fault
  or a difference of naming. A wrong binding is reported only if the address check finds a different target.
- A reference that cannot be built for a release stays in the denominator with its cause.
- Secondary: injected-fault detection per operator; immediate-check verdicts; position-check verdicts.
- Binaries are analysed locally and not redistributed; the repository receives hashes and result files only.

## Addendum A1 (30 Oct 2026, after opening only the source RPM of 211_49_1 release 2-3, before any other release)

The pilot source RPM shows that RHEL 10.2 builds its x86-64 modules with klp-build (`with_klp_build 1` on x86_64),
from the kernel tree of the exact kernel plus `klp-build-fixes.tar.gz`, 141 backported objtool patches. That set
includes `0051-objtool-Fix-data-alignment-in-elf_add_data.patch`, the upstream fix for the klp-build string-offset
fault of Section 7.3.

Added hypothesis, fixed now: a release whose `klp-build-fixes` set lacks the `elf_add_data()` alignment fix, or whose
source RPM has no such set, can carry the string-offset fault. For every release we record which objtool fixes its set
holds (by patch subject), and test the hypothesis with the census oracle's verdict on string references, confirmed by
the address check. The reference for klp-build modules is the independent compile of Section 5.2.3, as for the
klp-build comparison of Section 6.2. Nothing else in the pre-registration changes.

## Addendum A2 (30 Oct 2026, after the pilot on 211_49_1 release 2-3, before the other 13 releases)

Fixed from the pilot, applied unchanged to every release:

- Recipe `lab/s47/s47_build_one.sh`: kernel SRPM from the release's own source RPM, `rpmbuild -bp`, `configs/kernel-<ver>-x86_64.config` with the spec's CONFIG_LOCALVERSION, `make prepare`, the release's CVE patches in spec order, touched objects compiled with KCFLAGS="-ffunction-sections -fdata-sections" and gcc 14.3.1-4 (Red Hat), the banner of the exact-build `vmlinux` and of every reference object. The module is copied as `ko/livepatch-<release>.ko` so the S44 scorer's name pairing applies; its sha256 is recorded.
- Toolchain: klp-build modules carry no `.comment`, so census oracle v2.1 returns INCONCLUSIVE_TOOLCHAIN by rule T1F. That frozen verdict is recorded. Because the exact-build `vmlinux` and the references carry the same banner, the binding verdict is also reported with the toolchain gate off (`LPFID_DISABLE=T1`), beside it.
- Merged read-only data: klp-build places strings in a `.rodata` without SHF_STRINGS, which the naming rules and the address check (R6) do not map to text. Every relocation into such a section is tested by `lab/s47/s47_strstart.py`: STRING_START (offset begins a string, printk level prefix allowed), SYMBOL_START, MID_STRING (the elf_add_data() fault signature) or DATA (inspected). A binding divergence is called a naming difference only when the address check finds every other site the same and each differing `.rodata` site is STRING_START with the text the reference names.
- Pilot: v2.1 INCONCLUSIVE_TOOLCHAIN; with T1 off, DIVERGENT in `ipv6_clear_mutable_options` only, where the address check finds every site the same except three `.rodata` offsets, each STRING_START with the reference's text ("hop", "dest", "IPv6: overrun %sopts\n"); string test 47 STRING_START, 1 SYMBOL_START, 0 MID_STRING; position check CONSISTENT.
- Also run per release: the immediate check in the S44 A4 setting.

## Addendum A3 (30 Oct 2026, after the first full pass)

- Recipe: five 211.16.1 releases (1-7 to 2-11) failed the reference build on `kernel/locking/rtmutex.o`; kbuild never
  compiles `rtmutex.c` on its own, it is `#include`d by `rtmutex_api.c`. The recipe compiles the objects in the same
  directory that include such a file and keeps those the configuration builds; it fails only if none does. Applied to
  the five; the other nine touch no included file. Their binding verdicts were not read before the rule was set.
- Classification of gate-off divergences (`lab/s47/s47_classify.py`): relocations paired by offset in the function and
  resolved from their own bytes; SAME, LINE_ONLY (string equal except a ':<line>' number, klp-build's
  fix-patch-lines) or DIFFERENT. A first version parsed the address check's segment lines from stdout, where it
  writes none, and so classed every function SAME; it was replaced before any classification was used.
- Injected faults: the frozen oracle gives INCONCLUSIVE_TOOLCHAIN for every mutant, so detection is reported with
  the toolchain gate off (`LPFID_DISABLE=T1`, same scorer), as A2 does for the unmodified modules.

## Addendum A4 (30 Oct 2026, before running it)

- Instruction bytes: `body_check_v16.py` (the S44 A3 tool, unchanged) on each of the 14 unmodified modules against the
  reference objects of its binding verdict, as for the Amazon, openEuler and OpenAnolis modules. Differences in
  `init_module` and `cleanup_module` are scaffolding, as in S44. Output `lab/s47/results/body-rhel10.jsonl`.

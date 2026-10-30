# S47 result: RHEL 10 kpatch-patch modules (30 Oct 2026)

Pre-registration `internal/S47-PREREG-2026-10-30.md` (df39fd82), A1 (c550ccf3, klp-build and the elf_add_data
hypothesis), A2 (f7f7f2d7, recipe and tests fixed from the pilot). Evidence: `lab/s47/results/` (binaries stay on
Testbed B; module sha256 in each `meta.json`).

## Frame and coverage

RHEL 10.2 x86-64, two kernels (6.12.0-211.16.1 and 6.12.0-211.49.1), 16 releases. The two 0-0 releases ship no
module. All 14 modules were built by klp-build (spec `with_klp_build 1` on x86_64) and scored: 14 of 14.

Recipe change A3 (after the first full pass, before any verdict was read for the releases it affects): five
211.16.1 releases (1-7 to 2-11) failed the reference build because CVE patches touch `kernel/locking/rtmutex.c`,
which kbuild never compiles on its own; it is `#include`d by `rtmutex_api.c`. The recipe now compiles the objects that
include such a file and keeps those the configuration builds (`rtmutex_api.o`; `spinlock_rt.o` and `ww_rt_mutex.o`
need CONFIG_PREEMPT_RT). The five were rebuilt and scored with that rule; the other nine are unaffected (no included
.c touched).

## A1 hypothesis (string-offset fault)

Every release's `klp-build-fixes` set (77, 79 or 140 patches) contains the `elf_add_data()` alignment fix. The string
test finds no MID_STRING reference in any module: 1,345 references into merged `.rodata` are STRING_START, 19
SYMBOL_START (printk_index entries), 2 DATA (the start of a netlink policy table in `tcf_pedit_init`, releases 1-2 and
1-3; the binding check is consistent on that site). The hypothesis is not supported: no shipped RHEL 10 module
carries the fault.

## Binding (census oracle v2.1)

- Frozen verdict: INCONCLUSIVE_TOOLCHAIN for all 14 (rule T1F; klp-build modules carry no `.comment`). The exact-build
  `vmlinux` and every reference carry `GCC: (GNU) 14.3.1 20251022 (Red Hat 14.3.1-4)`.
- Gate off (A2): 9 CONSISTENT; 5 DIVERGENT in one or two functions each, `ipv6_clear_mutable_options` (211.49.1 2-3,
  211.16.1 2-11) and `skb_gro_receive` (211.16.1 1-8, 1-9, 2-10, 2-11). Classified by pairing relocations by their
  offset in the function and resolving each from its own bytes (`s47_classify.py`, `classify-rhel10.jsonl`):
  - `ipv6_clear_mutable_options`: SAME. The three `.rodata` offsets hold exactly "hop", "dest" and
    "IPv6: overrun %sopts\n"; `descriptor.15` and the call targets are the same.
  - `skb_gro_receive`: LINE_ONLY. The one differing site is the string "field \"frag + 1\" at net/core/gro.c:177" in
    the module against ":180" in the reference. klp-build runs `scripts/livepatch/fix-patch-lines`, which inserts
    `#line` directives "to preserve original __LINE__ numbers across patches"; 177 is the line of that memcpy in the
    kernel's own unpatched `gro.c`, and CVE-2026-46323.patch adds lines above it, so the plain reference compile
    gives 180. The once flag binds `__already_done.7` on both sides (offset 1 of `.data..once` in the reference).
- No divergence remains that is not one target named two ways or a line number renumbered by the generator's own
  documented step. No wrong binding was found in any RHEL 10 module.
- Position check (gcc 14, exact-build `vmlinux`): CONSISTENT on the 12 modules with livepatch symbols; NOT_APPLICABLE
  on 211.49.1 1-1 and 2-2 (no position site).

## Immediate check (S44 A4 setting, rule RS)

Raw: DIVERGENT on 12 of 14, every divergence in `init_module`/`cleanup_module` (the module's scaffolding against the
patched driver's own init and exit functions). After RS, as in the S44 tally: 14 of 14 CONSISTENT.

## Instruction bytes (A4)

`body_check_v16.py` (sha256 1c25eb4bb2c03c24, the S44 A3 tool) on the 14 modules against the references of the
binding verdict (`results/body-rhel10.jsonl`): 5 CONSISTENT, 9 DIVERGENT, all scaffolding aside. The 9 differ at 96
sites in 12 functions, and every site is a 5-byte or 2-byte nop in the module against a jmp in the reference. Each of
the 96 is a code field of a `__jump_table` entry in the reference (`s47_jl.py`, `results/jl-rhel10.jsonl`):

- 44 sites (`__ip_append_data`, `__ip6_append_data.isra.0`, `copy_process`, `skb_gro_receive`, `tpacket_fill_skb`)
  also have the entry in the module. The kernel writes nop or jmp into such a site from its key's state, so the two
  encodings are one site.
- 52 sites have no entry in the module (`s47_jlkey.py`, `results/jlkey-rhel10.txt`): 40 tracepoints in five kvm
  functions (`direct_map`, `ept_fetch`, `paging32_fetch`, `paging64_fetch`, `kvm_shadow_mmu_try_split_huge_pages`)
  and 12 dynamic-debug sites in two `mana_ib` functions, whose descriptors the module binds in `mana_ib` through
  `.klp.sym.mana_ib.__UNIQUE_ID_ddebug_*`. klp-build makes these inert by design when the key lives in a module:
  `validate_special_section_klp_reloc()` in `tools/objtool/klp-diff.c` skips the entry with the warning "disabling
  unsupported tracepoint", and RHEL klp-build-fixes patch 0048 ("objtool/klp: Disable unsupported pr_debug() usage",
  upstream e476bb277cf9) does the same for pr_debug(). Those trace and debug points cannot be enabled in the patched
  functions; the functions' other bytes and every binding are the same as the reference.

## Injected faults

Frozen oracle: every mutant INCONCLUSIVE_TOOLCHAIN (the gate fires first). Gate off (`results/results-rhel10-t1off.jsonl`,
same scorer, operators v2.1, seeds as registered): every mutant detected, 536 of 536. redirect1 134/134, swap 128/128,
addend 115/115, dropcall 127/127, sympos 32/32. rodsec, sibling and clonerb-klp found no eligible site.

## Summary

In the 14 RHEL 10 modules, built by klp-build with gcc 14, there is no wrong binding, no misplaced string reference,
no wrong symbol position and no changed instruction immediate. Every binding difference from an independent compile
is one target named two ways, or a warning string's line number kept at the kernel's original value by klp-build's
fix-patch-lines. The frozen census oracle cannot give a binding verdict on these modules, because they carry no
compiler banner; with the gate off, on the evidence of matching `vmlinux` and reference banners, it detects every
injected fault.

## Position sites actually tested (shipped modules, all corpora)

`possites.py` runs census oracle v2.1 unchanged with its sympos check wrapped to keep every row, over every unmodified
x86-64 module that still has its exact-build `vmlinux`: Amazon held-out draw (110) and census (232; 28 packages from
their gzipped `vmlinux`, sha256 checked against `~/s44/vmlinux-sha256.txt`), RHEL 10 (14) and the five openEuler
x86-64 units of `out-a3` (4.19, 5.10 SP1 to SP4). The two openEuler 6.6 units and the AArch64 units have no `vmlinux`
left on any host. 361 modules, 5,260 (function, livepatch symbol) uses; 15 name a symbol with more than one copy in
its target: `ext4_filetype_table` (CVE-2025-37785, 2 builds, 2 uses each), `_acpi_module_name` (CVE-2025-38386, 2
uses), `__skb_frag_unref.isra.0` (fragnesia, 5 builds) and `__refcount_add.constprop.0` (RHEL `copy_process`, 4
releases). Every module verdict is CONSISTENT, so each of the 15 binds the copy in the reference function's file.
Files: `results/possites-shipped.jsonl`, `results/possites-census-gz.jsonl`, `possites.py`, `possites_run.sh`,
`possites_gz.sh`.

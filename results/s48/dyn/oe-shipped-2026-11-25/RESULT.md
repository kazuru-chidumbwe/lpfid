# openEuler fixed hotpatch ACC-1-7, checked 25 Nov 2026

## What appeared
`repo.openeuler.org/openEuler-22.03-LTS-SP4/hotpatch_update/{x86_64,aarch64}/Packages/` lists
`patch-kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-7` (x86_64 dated 2026-Nov-25 06:37 in the repository index). No
updateinfo entry names CVE-2025-21727 or this kernel at 06:51 UTC. Baseline listing:
`results/s51/advisory-check-2026-11-25/baseline-0650Z/` (script `results/s51/advisory_check.sh`); a second check runs after
12:10 UTC.

| RPM | sha256 |
| --- | --- |
| ACC-1-6.x86_64 (faulty, S48) | a436d66a4f47ffa1751cafb649fd0f04a3bbc0809bbc650bfc9d6d8248e146e6 |
| ACC-1-7.x86_64 | 3d9379b51a753ff7857cea70c61916bb15a8fad748c45cecfac805505e75b6d2 |
| ACC-1-7.aarch64 | 51b3fe0df5d795a1d64cd889560915424358ed28910fc3b33073ae548179f0e3 |

Modules: `results/s51/advisory-check-2026-11-25/modules/` (ACC-1-6.ko c0da7627..., ACC-1-7.ko ead16b2f...,
ACC-1-7.aarch64.ko).

## Static (`.rela.kpatch.funcs` targets, read with a standalone ELF reader)
- ACC-1-6: replaces padata_replace and 12 others; `padata_free_shell` is not a target; the module carries its own
  `padata_free_shell.part.0`, which no target redirects to (the omission of 5.1).
- ACC-1-7 x86_64 and aarch64: the same 13 targets plus `padata_free_shell`; no `.part.0` clone in the module. This
  is openEuler's plan 2 (`-fno-partial-inlining` for padata.o) as checked on 7 Nov.

## Running kernel (the build host, S48 harness, `~/s48/dyn-oe1125`, 06:53 UTC; script `oe_shipped_2026_11_25.sh`)
Same KVM guest, kernel, helper and init as S48 R3 and the 7 Nov plan check; only the hotpatch module changes.
- ACC-1-6: enabled=1; sysfs lists padata_replace and 12 others, not padata_free_shell. Trace after enable:
  `padata_free_shell()` -> old `padata_free_shell.part.0()`; the fix's `synchronize_rcu` is not called there (the only
  one is inside the patched `padata_replace`). Matches S48 R3.
- ACC-1-7: enabled=1; sysfs lists `padata_free_shell,1`. Trace after enable: `padata_free_shell()` ->
  `padata_free_shell [vmlinux_ef7bfa2e_...]()` -> `synchronize_rcu()`, as plan 2 on 7 Nov.

The shipped ACC-1-7 puts the CVE-2025-21727 fix into effect on the running x86_64 kernel. Evidence copied home as
`oe1125.tgz`, sha256 34fbdb1e...626e4e equal on B and at home. aarch64: static only (no aarch64 guest for this kernel).

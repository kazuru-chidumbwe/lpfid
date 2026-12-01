# LPFid: fidelity checks for Linux livepatch modules

[![Preprint](https://img.shields.io/badge/preprint-10.5281%2Fzenodo.24716483-blue)](https://doi.org/10.5281/zenodo.24716483)
[![Software DOI](https://img.shields.io/badge/software-10.5281%2Fzenodo.23408955-blue)](https://doi.org/10.5281/zenodo.23408955)

A livepatch module can load, report itself enabled and finish its transition while the fix it was built from is not
in effect. LPFid checks a built module against an independent compile of the same fix and reports where the two
disagree, without knowing which fault, if any, is present. The repository holds the checks, the fault operators, the
scripts that built and scored every module, and the result files of the study.

## Requirements

- Python 3.11 or later, with `pyelftools` and `capstone==5.0.7`
- binutils and the compiler of the kernel under test, to build reference objects
- QEMU with KVM for the loader and behavioural checks

## Usage

```bash
git clone https://github.com/kazuru-chidumbwe/lpfid.git
cd lpfid
python3 -m pip install pyelftools capstone==5.0.7

# binding check: every relocation of each patched function against the reference objects
python3 oracle/blind-reloc-oracle-v2.1.py MODULE.ko REF.o [REF.o ...] --vmlinux PIN/vmlinux --modules-dir PIN

# scope check: every function the fix changes against the module's table of replaced functions
python3 results/s48/scope_diff.py --module MODULE.ko --orig O_DIR --lines L_DIR
```

The binding check prints a JSON report and exits 0 when the module is consistent with the reference objects and 1
when it diverges. The scope check prints the changed functions, the replaced functions and the difference as JSON;
`O_DIR` and `L_DIR` hold the touched objects compiled from the unpatched source and from the patched source with
`#line` directives (`results/s48/mkl.sh`). Both read x86-64 and AArch64 objects. The checks keep the file names they
had when they were first run, so every score can be reproduced with the version that produced it.

## Checks

| Check | File | What it decides |
| --- | --- | --- |
| Scope check | `results/s48/scope_diff.py`, with `results/s48/mkl.sh` and `results/s48/linecheck.py` | Whether every function whose compiled code the fix changes is in the module's table of replaced functions |
| Binding check | `oracle/blind-reloc-oracle-v2.1.py` | Whether each relocation in a patched function binds the same symbol, at the same addend, as the reference; with `--vmlinux`, whether every symbol position resolves to the copy defined in the right source file (position check). Earlier versions remain for the scores that used them |
| Stale-binding check | `results/s49/stale_bind.py` | Whether a livepatch relocation names the kernel's copy of a function that the module also defines and does not replace |
| Immediate check | `oracle/s27_immcheck.py` | Whether each patched function carries the same instruction immediates as the reference, outside relocation fields and control-transfer instructions. It reads ELF objects through `oracle/blind-reloc-oracle-v1.py`; set `S27_ORACLE_DIR` to a directory holding that file as `blind-reloc-oracle.py`, and `S27_DISABLE=T1,IMM-FRAME` |
| Byte comparison | `oracle/body_check_v16.py` | Whether the patched functions' instruction bytes match the reference after relocation fields are masked |
| Eligibility check | `eligibility/` | Whether a module carries callbacks, shadow variables or other state that make a revert test invalid |
| Behavioural check | `behavioural/` | Whether a probe written from the fix sees it before loading, after enabling and after disabling; one contract per fix in `behavioural/contracts/` |

The binding check's naming rules can be switched off one at a time with `LPFID_DISABLE` (for example
`LPFID_DISABLE=N1C`). `preregistration/S16-oracle-freeze.md`, `preregistration/S43-heldout.md` and
`preregistration/S44-census.md` list the SHA-256 of each version.

## Repository structure

| Directory | Contents |
| --- | --- |
| `corpus/` | Fix selection from the kernel CNA records, the build runner, the independent reference compiles and the klp-build runner |
| `mutation/` | The operators that edit built modules |
| `scoring/` | Scoring of each build set with every check version, the ablation and the cost measurement |
| `runtime/` | The loader check in a virtual machine and the end-to-end check of a wrong `pwq_cache` binding (CVE-2026-43074) |
| `generators/` | The kpatch-build and klp-build comparison |
| `presence/` | The patch presence test runs |
| `faults/` | The codebook and coding of kpatch's defect history |
| `figures/` | The scripts that draw the figures |
| `results/` | The result files (below). Kernel build products are listed with their SHA-256 in `results/BUILD-PRODUCTS.md` and rebuilt rather than stored |
| `preregistration/` | The study protocols, each written before the runs it governs |

`MANIFEST.sha256` lists the SHA-256 of every file.
Evidence still under coordinated disclosure is identified by its SHA-256 in `WITHHELD-EVIDENCE.md`.

## Results

| Topic | Files |
| --- | --- |
| Fault classes from kpatch's defect history | `faults/` |
| Scope check on shipped modules, and the openEuler hotpatch for CVE-2025-21727 on a running kernel | `results/s48/`, `preregistration/S48-scope-shipped.md` |
| openEuler's corrected hotpatch ACC-1-7 on the same running kernel | `results/s48/dyn/oe-shipped-2026-11-25/` |
| All openEuler hotpatches on both architectures, the advisory checks and the clone precondition | `results/s51/results/openeuler/`, `results/s51/results/p1/`, `results/s51/advisory-check-2026-11-25/`, `results/s51/advisory-check-2026-11-28/` |
| AArch64 builds that bind a call to the kernel's unfixed clone, and the stale-binding check | `results/s49/results/c1/`, `results/s49/results/stale-c1/`, `results/s49/stale_bind.py`, `results/s52/` |
| Bindings, immediates and instruction bytes of unmodified shipped modules: Amazon Linux 2023 (x86-64, AArch64), OpenAnolis 7.7, openEuler | `results/s44/`, `results/s26/`, `results/s39-aarch64/`, `results/s34/`, `results/s34-patched-functions.json`, `results/s40-openeuler/`, `results/s45/S45-ADDRESS-CHECK.md`, `results/s45/addr_equiv.py`, `results/BUILD-PRODUCTS.md` |
| Packages that ship no module | `results/s46/`, `preregistration/S46-post-frame.md` |
| RHEL 10 modules built by klp-build. Red Hat's packages may not be redistributed, so each module is identified by its SHA-256 in `releases/<release>/meta.json` | `results/s47/`, `preregistration/S47-shipped-rhel10.md` |
| SUSE reference objects against SUSE's shipped kernels, by function size (no SUSE package is included) | `results/s54-size/` |
| SUSE triage of the units the scope check flags and of the partial units (78 candidates, 492 partial units): true changed lines in the patched source, caller checks on the reference objects and SUSE's shipped kernels, SUSE's livepatch sources, CVE records, and the commits behind "outside the claimed fix" | `results/s54-triage/`, `results/s54-partial-triage/`, `WITHHELD-v131.md` |
| SUSE's own kernels under KVM with SUSE's livepatches: what runs when the eventpoll and AF_ALG AEAD paths are triggered | `results/s54-live/` |
| kpatch's clone rule: upstream `create-diff-object` on the openEuler objects, and synthetic fixes built with Amazon's kpatch-build | `results/s48/dyn/evidence/`, `results/s48/xd/` |
| Real stable fixes that meet the clone precondition, the modules kpatch-build and klp-build built from them, and their load check | `results/s49/results/results-A.jsonl`, `results/s49/results/results-B.public.jsonl`, `results/s49/results/results-confirm.public.jsonl`, `results/s49/results/loadcheck/rows.public.jsonl`, `preregistration/S49-scope-real-fixes.md`, `results/s49/WITHHELD.md` |
| A wrong `pwq_cache` binding from kpatch-build v0.9.10 | `results/case-43074.md`, `runtime/case-43074/` |
| klp-build on Linux 6.19: string offsets and a jump table left behind | `results/generators/`, `results/klp-6.19/`, `results/s49/rbpf/` |
| Replay of kpatch's historical defects, and injected omissions (`dropentry`) | `results/s50/` |
| What the loader and livepatch core accept | `results/loader-s2-analysis.json`, `results/loader-fixtures-analysis.json`, `runtime/` |
| Injected faults on x86-64 and AArch64 | `results/s2-operator-mutants.json`, `results/arm64/`, `scoring/`, `results/s45/S45-S2-V21-RESCORE.md`, `results/s45/s2-v21.jsonl` |
| Held-out draw and census of Amazon Linux 2023 packages | `results/s43/`, `preregistration/S43-heldout.md`, `results/s44/`, `preregistration/S44-census.md` |
| `sibling` operator, same-toolchain comparison with no naming rule, immediate check on constant mutants | `results/s41-oracle-v18/`, `results/s42-baseline/`, `results/s27/` |
| Stale-binding check on unmodified modules and on the `stalebind` operator | `results/s49/results/stale-bind.public.jsonl`, `results/s49/results/stalebind/` |

## Reproducing the builds

The builds used kpatch-build v0.9.7 to v0.9.11 and the in-tree klp-build of Linux 6.19 with gcc 13.3.0. The
shipped-module references use each distribution's own compiler, kernel configuration and make command, as the study
protocols state; `results/s44/Dockerfile.s39` is the AArch64 builder. The scripts carry the paths of the machines
used; set them for yours first.

## License

Code: MIT, see [`LICENSE`](LICENSE). Data in `results/`, `faults/` and `preregistration/`: CC BY 4.0, see
[`LICENSE-DATA`](LICENSE-DATA).

## Citation

The study is described in S. Kazuru, "Loaded but Not Fixed: An Empirical Study of Livepatch Fidelity in Linux",
preprint, 2026, https://doi.org/10.5281/zenodo.24716483. Please cite it for the study.

For the software and data, please cite the archived version: https://doi.org/10.5281/zenodo.24644743 (version 1.3.1).
The concept DOI https://doi.org/10.5281/zenodo.23408955 resolves to the latest version. `CITATION.cff` carries the
metadata.

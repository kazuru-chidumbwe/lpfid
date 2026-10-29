# S46: Amazon Linux 2023 livepatch packages published after the census frame (pre-registration, 30 Oct 2026)

Committed before any S46 package is downloaded.

## Sample

Every `kernel-livepatch-6*` package name in the Amazon Linux 2023 livepatch repository (releasever=latest, queried
on Testbed B 29 Oct 2026, `~/s46/lp-latest.txt`) that is absent from the S44 frame (`lab/s44/frame-*-2026-10-24.txt`).
The S44 frame was read through the builder's pinned release, so it ends at builds of 25 Sep. Six names, x86-64:

- kernel-livepatch-6.12.111-136.204 (built 6 Oct)
- kernel-livepatch-6.1.188-233.393 (6 Oct)
- kernel-livepatch-6.18.54-121.166 (6 Oct)
- kernel-livepatch-6.1.189-236.399 (19 Oct)
- kernel-livepatch-6.18.56-125.164 (19 Oct)
- kernel-livepatch-6.12.113-138.209 (20 Oct)

Each is taken at its latest release on the run date. No name is dropped; a package that cannot be built or scored
stays in the denominator with its cause.

## Pipeline (unchanged from S44 x86-64)

- Reference build: `s43_build_one_x86.sh` in the `s26-builder` container, run with `-e DNF_VAR_releasever=latest`
  so dnf sees packages newer than the image's pinned release. No recipe file is edited.
- Scoring: `s44_score.py` with census oracle v2.1 (sha256 6d63c19d...) and operators v2.1 (f90337f3...), sympos
  with the exact-build `vmlinux`.
- Immediate check: `s44_imm.py` setting as in S44 A4.

## Outcomes

- Primary: unmodified-module binding verdict per module and per distinct fix (CVE identifier, else code name).
- Any alarm on an unmodified module is resolved with the S45 address check (`lab/s45/addr_equiv.py`) and root-caused
  before it is called a fault or a difference of naming. A wrong binding is reported only if the address check finds
  a different target.
- Secondary: injected-fault detection per operator; immediate-check verdicts.
- AArch64 is out of this run (no Graviton host). Not extended after the results are seen.

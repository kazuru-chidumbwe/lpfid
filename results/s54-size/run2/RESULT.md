# S54 step 3.2: SUSE reference objects against SUSE's shipped kernels (run 2, SP6 and SP7, 28 Nov 2026)

Script `../s54_size_check.py` (sha256 in script.sha256), output `size-check.jsonl`, summary `size-check-summary.json`,
tally `differ_tally.py` (run on the build host and again here; same output).

- Releases with reference objects: 56 (704 units). 13 SP6 releases (150600.23.84 to 150600.23.138) have no
  kernel-default package in the SCC Basesystem SP6 Pool or Updates repositories, so 43 releases are checked.
- Functions compared by name in the shipped kernel-default (vmlinux, then the modules under the object's directory):
  208,542 with a match. EQUAL 203,819 (97.74 %), AMBIGUOUS 3,839 (1.84 %, name defined more than once in the
  shipped binary), DIFFER 884 (0.42 %). ABSENT 0: every function the reference keeps out of line exists under the
  same name in the shipped kernel.
- DIFFER: 55 distinct function names; 733 of the 884 differ by exactly 3 bytes (reference 3 bytes larger);
  416 in vmlinux, 175 in nfsd.ko. None of the 37 functions that SUSE's T1 step leaves for a running-kernel check is
  among them.
- Reading: the reference reproduces SUSE's shipped code generation at function granularity; S54 scope verdicts
  stand on this reference.

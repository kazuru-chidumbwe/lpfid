# S46 result: post-frame Amazon packages, and what "MISSING_SOURCES" was (30 Oct 2026)

Pre-registration: `preregistration/S46-post-frame.md`, committed before any download.

## Frame

The S43/S44 frame was read on Testbed B through the `s26-builder` image, whose `system-release` is
2023.12.20260930. dnf resolves `$releasever` to that release, so the frame is the livepatch repository of Amazon
Linux 2023 release 2023.12.20260930 (latest build in that view: 25 Sep 2026 01:45). Queried with
`--releasever=latest` on 29 Oct 2026 (`results/s46/lp-latest.txt`, `results/s46/lp-latest-aarch64.txt`), the repository holds 179 names.

## The six post-frame names

kernel-livepatch-6.12.111-136.204, 6.1.188-233.393, 6.18.54-121.166 (6 Oct), 6.1.189-236.399, 6.18.56-125.164
(19 Oct), 6.12.113-138.209 (20 Oct). Each has one release, 1.0-0, on x86-64 and AArch64, and `rpm -qlp` gives
"(contains no files)" for all six x86-64 binary packages. Every release built after the frame, on either
architecture, is one of these empty 1.0-0 packages. No livepatch module was published after the frame up to
29 Oct 2026. S46 has nothing to score.

## What MISSING_SOURCES was in S43/S44

`s43_build_one_x86.sh` prints MISSING_SOURCES when it finds no kernel source rpm or no patches, which is also what an
empty package gives. All 22 x86-64 packages that S43 (4) and S44 (18) recorded as MISSING_SOURCES were checked in the
frame's view (`results/s46/missing-check.txt`): each has a single release, 1.0-0, with no `.ko` file, and its source rpm is the
kernel's own. They ship no module; no source was missing. The one NO_VMLINUX package
(kernel-livepatch-6.1.182-227.378) is unchanged.

## Coverage

On x86-64, 112 of the 113 packages in the frame that ship a module were scored; the other published no debug
`vmlinux`. Every other package that did not score ships no module.

# S54 (SUSE Linux Enterprise 15 SP6 and SP7) candidate triage, 28 Nov 2026

Protocol: `internal/TRIAGE-S54-S56U-PROTOCOL-2026-11-25.md`, with T1 (S54 amendment of 19 Nov). 78 SCOPE_CANDIDATE
units; T1 resolved 3 (REACHED_VIA_CALLERS with a module copy). The other 75 were read at line level and against
SUSE's own livepatch sources and shipped kernels. Result: all 78 complete; no gap, so no running-kernel check needed.

## Steps and files (the build host `the build host's S54 directory`, copies here)
1. `s54_lines.py` -> `s54-lines.jsonl` (289 left-out functions after T1): every changed line of the unit's fix patches
   mapped to its function by DWARF decl_line in the patched reference objects; per f: own changed lines, inlined
   changed functions. NO_FIX_LINE 181, OWN 60, INLINED 38, NO_DIE 10.
2. `s54_lpsource.py` / `s54_perfix.py` -> per open fix, SUSE's livepatch source (debugsource package of the unit):
   the bsc directory, its klpp_ functions and header. SUSE defines its own copy of every open function except the
   two of the second skbuff patch; klp-ccp copies are called from the replaced functions and are not registered.
3. Callers: T1 records (reference O objects) for static functions; for the global ones, the call instructions of
   SUSE's shipped kernels (`calls.py`, `suse_check2.sh`; kernel-default 6.4.0-150700.53.25, 6.4.0-150600.23.81,
   6.4.0-150700.53.78, sha256 checked against the repository metadata):
   - aa_may_manage_policy: called only by ns_mkdir_op, ns_rmdir_op, policy_update, profile_remove (all replaced).
   - iscsi_encode_text_output: called only by iscsi_target_do_login (replaced), twice.
   - __mptcp_subflow_push_pending and mptcp_subflow_shutdown: in the shipped kernels of the affected releases they
     call mptcp_schedule_work out of line, and the livepatch replaces mptcp_schedule_work. The reference marks them
     changed because the patched build inlines the fixed mptcp_schedule_work. (On 53.78, a later kernel that already
     contains the fix, GCC splits it into mptcp_schedule_work.part.58; no livepatch for this fix targets 53.78.)

## Units (78)
| Reason | Units |
| --- | --- |
| Every left-out function with a changed line is called only by functions the livepatch replaces (T1: 3; here: 43) | 46 |
| No left-out function holds or inlines a changed line (code generation only) | 27 |
| The only such function is the module's initialisation function, which cannot be live patched | 3 |
| The remaining function changes only through a second upstream patch (CVE-2026-43503) that names the livepatch's CVE in its References; SUSE's livepatch bsc1264459 states "Fix for CVE-2026-43284" only | 2 |

## Line step re-derived, 28 Nov 2026 evening (supersedes the line labels above)
`s54_lines.py` took changed-line numbers from the @@ headers of the fix patches. SUSE's backports keep upstream's hunk
numbers and patch(1) applies them with an offset (CVE-2026-43503: the `skb_shift` line is numbered 3790, `onlymerged:`
sits at line 4003 of linux-6.4), so lines were attributed to the function that many lines earlier. Re-derived:
`truelines.py` (each patch applied in order to the unit's O tree, expanded again from its kernel-source tag exactly as
`s54_one.sh` does; diff -U0 per step; lines mapped into the final P numbering), all 52 tags, 570 units, every patch
applied; `s54_lines_v2.py` (MODE=cand) -> `s54-lines-v2-cand.jsonl`. Labels: NO_FIX_LINE 181 -> 98, OWN 60 -> 71,
INLINED 38 -> 110, NO_DIE 10 (module init/exit aliases); 85 labels change in 24 units (72 NO_FIX_LINE -> INLINED,
12 -> OWN, 1 OWN -> NO_FIX_LINE).
New positives and how they resolve:
- mptcp CVE-2025-40258: `__mptcp_data_acked`, `mptcp_data_ready`, `mptcp_retransmit_timer`, `mptcp_timeout_timer`
  (with `__mptcp_subflow_push_pending`, `mptcp_subflow_shutdown`) inline the changed `mptcp_schedule_work`; in all six
  affected shipped kernels (23.73, 23.78, 23.81, 53.19, 53.22, 53.25) every one calls `mptcp_schedule_work` out of
  line (`shipped-mptcp78.jsonl`), and the livepatch registers it.
- Bluetooth CVE-2024-56605 (4 units, 23.30): the fix adds `sock->sk = NULL` in the static `l2cap_sock_alloc`; its
  callers `l2cap_sock_create` and `l2cap_sock_new_connection_cb` are both registered (bsc1235062 livepatch_main.c)
  and call SUSE's `klpp_l2cap_sock_alloc`, which carries the line.
- CVE-2026-43503 (the same 2 units): `__pskb_copy_fclone`, `skb_gro_receive`, `skb_segment`, `skb_shift` and
  `udp_gro_receive` change only through the 43503 patch; both units' livepatch sources say "Fix for CVE-2026-43284,
  bsc#1264459" only.
Recount (`classify78.py` -> `classify78.json`): all 78 complete, none open.
| Reason (a unit can have several) | Units |
| --- | --- |
| Every left-out function with a changed line is called only by registered functions | 26 alone, 8 with others |
| The left-out function only inlines a changed function that every affected shipped kernel calls out of line, and the livepatch registers it | 10 alone, 8 with others |
| No left-out function holds or inlines a changed line (code generation only) | 26 |
| T1 (a module copy reached through replaced callers) | 3 |
| Only the module's init function | 3 |
| Module exit function | 4 with others |
| Change only through the CVE-2026-43503 patch, outside the claimed fix | 2 with others |
GLOBAL functions (aa_may_manage_policy, iscsi_encode_text_output): shipped-kernel callers on every affected kernel,
pass running (`~/s54/shipped-global`).

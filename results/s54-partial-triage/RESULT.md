# Triage of the partial (header) rows that leave a changed function out, 28 Nov 2026

Why: tbl:scope's caption said "Partial rows change a header outside the touched directories, and none of them is a
[A line about a finding under coordinated disclosure is removed from the public copy.]
16, Oracle paired with RHEL 9 6 of 8. Amazon (examined in S48 R4), RHEL 9 (9 of 9 complete) and openEuler (11 of 11)
needed nothing. Protocol: internal/TRIAGE-S54-S56U-PROTOCOL-2026-11-25.md, the same steps as the candidate triage.

[A line about a finding under coordinated disclosure is removed from the public copy.]
[A line about a finding under coordinated disclosure is removed from the public copy.]

## SUSE Linux Enterprise 15 SP6 and SP7, 492 rows (lab/s54/results/final-20261121/results.jsonl)
T1 (static reach, tools/s54_t1_reach_partial.py, the frozen T1 script with the row filter changed): 13,462 left-out
functions; 526 REACHED_VIA_CALLERS, 8,050 UNREPLACED_CALLER, 4,886 GLOBAL; 107 distinct (function, object).
Line level: tools/s54_lines_partial.py (frozen s54_lines.py with the row filter and T1 file changed, run in 24
shards). Results below once the run ends.

SUSE's livepatch for CVE-2026-31431 (bsc1263689, debugsource of kernel-livepatch-SLE15-SP7_Update_2-19):
`klpp__aead_recvmsg` allocates a per-request TX list, pulls the TX data into it with `af_alg_pull_tsgl(sk, processed,
areq->tsgl, 0)`, copies the associated data with its own `memcpy_sglist`, and runs the cipher from that list into the
RX list, so it operates out of place; `klpp_crypto_authenc_esn_decrypt` and `_decrypt_tail` carry the authencesn
fixes. The af_alg helpers are called with offset 0 (above).

## 28 Nov evening: caller check, shipped kernels, and a fault in the line step

### Caller check (tools/callers2.py, v3, sha256 c73e3dd7...)
v1 named static functions by section symbol (.text.<f>) and missed callers; v2 mapped them but counted `.smp_locks`
entries (addresses of lock-prefixed instructions inside a function) as taking the function's address. v3 counts a
data reference as address-taking only when it names the function's start (addend 0) and ignores `.smp_locks`.
v3 output out/callers2-partial-v3.jsonl (sha256 78fd1a5f...): 6,931 (unit, function) rows; REPLACED_CALLERS 2,944,
UNREPLACED_CALLER 2,163, GLOBAL 1,824. v1 and v2 outputs kept on the build host, not used.

### Shipped kernels (tools/shipped_calls.py + shipped_one.sh, out/shipped-calls.jsonl sha256 242ccfad...)
For each left-out function whose reference build changes only because it inlines a changed function g: every
affected shipped kernel-default package in ~/s54/pkg (34 kernels, out/packages.txt with sha256), vmlinux and the
modules exfat, tls, algif_aead; module calls read from PLT32/PC32 relocations. Ten SP6 kernels (23.84 to 23.118) are
LTSS releases that this subscription cannot fetch (not in the Basesystem Updates metadata).
- CVE-2024-50302 (HID, 18 units, 23.22 and 23.25): `__hid_request` calls `hid_alloc_report_buf` out of line, and
  the livepatch replaces `hid_alloc_report_buf` (livepatch_main.c registration). Covered.
- CVE-2025-40258 (mptcp, 177 units, 18 kernels): all six left-out functions call `mptcp_schedule_work` out of line
  in every kernel; the livepatch replaces it. Covered. (`mptcp_timer_pending` has no symbol: always inlined.)
- CVE-2024-50154 (tcp-dccp, 5 units): `inet_csk_complete_hashdance` and `inet_csk_reqsk_queue_drop_and_put` call
  the replaced `inet_csk_reqsk_queue_drop` out of line. Covered.
- CVE-2025-21659 (netdev napi, 61 units, 7 kernels): `netdev_nl_napi_dump_one` calls the replaced
  `netdev_nl_napi_fill_one` out of line. Covered.
- CVE-2026-46242 (eventpoll, 162 units): `do_epoll_ctl` and `ep_clear_and_put` call `ep_remove_safe` out of line,
  which calls the replaced `__ep_remove` out of line; `eventpoll_release_file` calls `__ep_remove` directly
  (6.4.0-150700.53.66 read in full: callers of `__ep_remove` are `ep_remove_safe` and `eventpoll_release_file`).
  The removal path reaches the fix. Their own changed lines: pending the corrected line step.

### Read against SUSE's sources
- CVE-2026-23004 (dst, 190 units). Upstream 9a6f0c4d5796 tests `if (ul)` in `rt_del_uncached_list` and
  `rt6_uncached_list_del` and therefore sets `dst->rt_uncached_list = NULL` in `dst_init`. SUSE's replacements
  (bsc1258655) keep the list test, made safe: `if (!list_empty_careful(&rt->dst.rt_uncached))` with
  `list_del_init`, and never read `rt_uncached_list` before it. `dst_init` and `__metadata_dst_init` (which inlines
  it) change only by the store that SUSE's form does not read. Vendor's own form of the fix.
- CVE-2025-38206 (exfat, 121 units, 13 kernels). SUSE registers only `exfat_free_upcase_table` (adds
  `vol_utbl = NULL`). In shipped exfat.ko (23.22 and 53.6 read) `exfat_create_upcase_table` inlines it three times
  (`kvfree(sbi->vol_utbl)`, offset 0x68, no store). Upstream's double free needs `exfat_kill_sb` -> `delayed_free`
  after a failed mount; these kernels have no `exfat_kill_sb` (`kill_sb` = `kill_block_super`), a failed mount frees
  `sbi` in `exfat_fill_super` (`s_fs_info = NULL; kfree(sbi)`, two kfree calls in the shipped function), and
  `exfat_delayed_free` runs only from `exfat_put_super` of a mounted superblock. No kernel-source tag of the 13
  carries "exfat: free the sbi and iocharset in ->kill_sb". The fault path the fix closes does not exist in these
  kernels; no gap.
- CVE-2026-23240 (tls, 26 units). SUSE's kernel backport adds a `tx_work.disabled` flag (6.4 has no
  `disable_delayed_work_sync`); the livepatch (bsc1262404) uses its own bit BIT_DISABLED_CVE_2026_23240 in
  `tx_bitmask`, set in `klpp_tls_sw_cancel_work_tx` and tested in `klpp_tls_encrypt_done` and `klpp_tx_work_handler`,
  and leaves `tls_sw_write_space` unchanged. `tls_sw_write_space` schedules only after `test_and_set_bit(
  BIT_TX_SCHEDULED)` returns 0, and the replaced cancel sets that bit before `cancel_delayed_work_sync`, so a write-space
  call after it cannot schedule. The remaining window (a CPU between its test_and_set and schedule_delayed_work across
  the whole cancel) is the one SUSE's kernel fix also leaves, since its added check follows the same test_and_set.
  Vendor's own form of the fix.
- CVE-2024-26923 (af_unix, 3 units, 6.4.0-150600.21). The CVE record (out/cve26923.json, sha256 a400b7e4...) names
  only 47d8ac011fe1 and its stable copies. SUSE's series tags three prerequisite commits with the CVE (97af84a6bba2
  atomic -> plain `inflight`, d0f6dc263468 BUG_ON -> WARN_ON_ONCE, 4d322dce82a1 lockdep annotation), and these are
  what the left-out `unix_inflight`, `unix_notinflight`, `unix_state_double_lock` carry; SUSE replaces `unix_gc`.
[A line about a finding under coordinated disclosure is removed from the public copy.]

### Fault in the line step (s54_lines.py, s54_lines_partial.py, and s56u2 fixlines.py)
The line step took changed-line numbers from the patch files' @@ headers. SUSE's backports keep upstream's hunk
numbers (e.g. CVE-2026-43503: the `skb_shift` line at 3790, `onlymerged:` is at line 4003 of linux-6.4), and patch(1)
applies them with an offset, so lines were attributed to the function about that many lines earlier (the `skb_shift`
line to `skb_zerocopy`, the `skb_segment` lines to `skb_segment_list`). Ubuntu's format-patch files are relative to
the commit's parent and shift when applied to the unit's tag; the old output shows lines owned by
`__compiletime_assert_N` (BUILD_BUG_ON), which the Ubuntu tool did not exclude. Every OWN / INLINED / NO_FIX_LINE
label of the S54 78-candidate triage, of this partial triage and of the S56U-2 triage is therefore re-derived:
- tools/truelines.py: applies each patch in order to the unit's O tree (SUSE: kernel-source tag + sequence-patch, as
  s54_one.sh; Ubuntu: git archive of the O tag), diff -U0 per step, lines mapped into the final P numbering
  (unit-tested on insert / delete / modify). truelines_rel.sh / truelines_all.sh (S54, 52 tags, 570 units),
  truelines_u.sh (S56U-2, 62 units, all OK).
- tools/s54_lines_v2.py (MODE=cand / partial) and s56u2 triage/tools/fixlines_v2.py read those lines; the Ubuntu tool
  also skips __compiletime_assert owners as the S54 tool does.
Results below once both runs end; every category that rests on line labels is re-checked against them.

### GLOBAL functions with an own changed line: callers on every affected kernel (out/shipped-global.jsonl)
- `aa_may_manage_policy` (CVE-2026-23268): in the 19 fetchable kernels called only by `ns_mkdir_op`, `ns_rmdir_op`,
  `policy_update`, `profile_remove` (all registered).
- `iscsi_encode_text_output` (CVE-2026-63887): in 21 kernels called only by `iscsi_target_do_login` (registered).
- `tls_strp_msg_load` (CVE-2025-38616): in 15 kernels called only by `tls_rx_rec_wait` (registered).
- LTSS kernels (not fetchable): the source of the first and last LTSS tags, rpm-6.4.0-150600.23.84 and .23.130,
  expanded as s54_one.sh does (tools/grep_tag.sh; out/grep-rpm-6.4.0-150600.23.84.txt, .23.130.txt), names the same
  call sites (aa_may_manage_policy: policy_update, profile_remove, ns_mkdir_op, ns_rmdir_op; iscsi_encode_text_output:
  iscsi_target_handle_csg_zero/one, both in SUSE's klpp set with iscsi_target_do_login; tls_strp_msg_load:
  tls_rx_rec_wait). SUSE builds without LTO, so a global function has no callers outside its source call sites.
- `tls_strp_msg_done` and `tls_strp_check_rcv` have unregistered callers (tls_rx_rec_done / tls_sw_* and
  tls_strp_data_ready, tls_strp_work, do_tls_setsockopt_conf): decided by what their changed lines are (below).

## RESULT after the corrected line step (28 Nov, 22:05): no gap in any of the three corpora
Line labels re-derived for the 492 partial rows (out/s54-lines-v2-partial.jsonl.gz, sha256 a7d5b820...): 2,623 of
13,313 labels change (NO_FIX_LINE -> OWN 1,786, -> INLINED 392; OWN -> NO_FIX_LINE 278; INLINED -> OWN 167); 67
left-out functions hold or inline a changed line. Caller check v3.1 on these labels: out/callers2-partial-v31b.jsonl.gz.
Classifier tools/classify_partial.py (reasons exactly as established above) -> out/classify-partial.json: 492 of 492
complete, 0 open. Units in which each reason applies (a unit usually has several):
| Reason | Units |
| --- | --- |
| Every caller of the changed function is registered, directly or through another such function | 436 |
| The change comes only from a commit outside the claimed fix (CVE-2026-43503 patch where the livepatch claims 43284/46300; af_unix, tls msg_ready and eventpoll series commits the CVE records do not name) | 351 |
| A global changed function whose callers in every affected kernel are registered (shipped kernels; LTSS kernels from source) | 327 |
| The function only inlines a changed function that every affected shipped kernel calls out of line, and the livepatch registers it | 246 |
| SUSE's own form of the fix (CVE-2026-31431 out of place in klpp__aead_recvmsg; CVE-2026-23004 list test) | 238 |
| No left-out function holds a changed line (code generation), incl. teql: the hunk only removes dev_reset_queue | 140 |
| The fault the fix closes has no path in these kernels (exfat CVE-2025-38206) | 121 |
| Module exit function (ip_vs_ftp) | 117 |
| SUSE's own form of the fix, judgement call (tls CVE-2026-23240) | 26 |
Further reads behind these reasons:
- Bluetooth CVE-2024-8805 (23 units): `hci_user_confirm_request_evt` is reached only through `hci_ev_table`;
  SUSE's `klpp_hci_event_packet` (registered) dispatches through its own table whose entry 0x33 is
  `klpp_hci_user_confirm_request_evt` (bsc1240840).
- teql CVE-2026-23449: the sch_generic.c hunk only removes `dev_reset_queue` (moved for teql); the line step places a
  removal at the next line, the declaration of `some_qdisc_is_busy`, so `dev_deactivate_many` was a false positive.
  SUSE's `klpp_teql_destroy` calls its own `klpp_dev_reset_queue` (bsc1262213), which takes the seqlock.
- CVE records (out/cve-*.json): CVE-2025-38616 names only 6db015fc4b5d; CVE-2026-46242 only a6dc643c6931 (which
  changes `ep_remove`, SUSE's `__ep_remove`, registered); CVE-2026-23449 66360460cab6.
- CVE-2026-43503 / 46300 (26 units): every unit's livepatch source read; none claims CVE-2026-43503; each claims
  CVE-2026-46300 through SUSE's pre-upstream "propagate shared-frag marker through pskb_copy()" (Submitted, plus local
  fixups; skb_gro_receive, __pskb_copy_fclone, skb_shift, skb_try_coalesce, all registered), which the unit's step set
  aside because it no longer applies after the 43503 patch; `skb_segment` and `skb_gro_receive_list` change only
  through 43503.
[A line about a finding under coordinated disclosure is removed from the public copy.]
the Oracle triage read the patch files, not the line mapping). Running-kernel checks P1 to P4 on the build host: done.

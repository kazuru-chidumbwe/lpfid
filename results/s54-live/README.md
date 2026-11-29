# S54 running-kernel sample (29 Nov 2026, the build host)

SUSE's own kernel-default (from ~/s54/pkg, sha256 in each `inputs.sha256`) booted under KVM from an initramfs with
static busybox, the modules in `deps.txt`, SUSE's shipped livepatch module of the unit, and two static trigger
programs (`epoll_del.c`, `aead.c`). `init` records the livepatch sysfs tree, every function ftrace redirects to the
livepatch, the redirection state of the functions in `watch.txt`, and a function trace filtered on `trace.txt` while
the triggers run. Host side: `run_unit.sh UNIT KVER`.

| Unit | Kernel | Result |
| --- | --- | --- |
| kernel-livepatch-6_4_0-150600_23_60-default-20 | 6.4.0-150600.23.60 | enabled, 69 functions redirected; `klpp___ep_remove <- do_epoll_ctl` 3 of 3 removals (ep_remove_safe inlined); `klpp_aead_recvmsg <- sock_recvmsg`; mptcp_schedule_work, hid_alloc_report_buf, exfat_free_upcase_table redirected; do_epoll_ctl, ep_clear_and_put, eventpoll_release_file, mptcp_data_ready, exfat_create_upcase_table not redirected |
| kernel-livepatch-6_4_0-150700_53_16-default-19 | 6.4.0-150700.53.16 | enabled, 63 redirected; `do_epoll_ctl -> ep_remove_safe -> __ep_remove -> klpp___ep_remove` 3 of 3; `klpp_aead_recvmsg`; mptcp_schedule_work redirected |
| kernel-livepatch-6_4_0-150600_23_22-default-10 | 6.4.0-150600.23.22 | enabled, 7 redirected; hid_alloc_report_buf redirected, `__hid_request` (left out) not; no eventpoll fix in this unit, so `__ep_remove <- do_epoll_ctl` runs unredirected (control) |

In unit 23.60 default-20 `__hid_request` and `tls_sw_write_space` are themselves registered (later livepatch
versions); the triage's HID and tls units are other units.

#!/usr/bin/env python3
"""S54 partial (header) rows, recount with the corrected line step (lines-v2/s54-lines-v2-partial.jsonl) and the caller
check v3.1 on it (callers2-partial-v31b.jsonl), 28 Nov 2026. Each left-out function f that holds or inlines a changed
line (init/cleanup excluded) gets one reason per fix patch that changes it; the reasons are those established in
RESULT.md ("28 Nov evening"). f is OPEN if any of its patches has no reason. Run in the build host's S54 directory."""
import collections, json, re

SUF = re.compile(r"(\.(isra|constprop|part|cold|llvm)(\.N|\.\d+)?)+$")
n = lambda s: SUF.sub("", s)
res = {json.loads(l)["pkg"]: json.loads(l) for l in open("results.jsonl")}
units = sorted(p for p, r in res.items() if r.get("verdict") == "PARTIAL_HEADER" and r.get("verdict_full") == "SCOPE_CANDIDATE")
cal = {(json.loads(l)["pkg"], json.loads(l)["function"]): json.loads(l)["v"] for l in open("callers2-partial-v31b.jsonl")}
rows = collections.defaultdict(list)
for l in open("lines-v2/s54-lines-v2-partial.jsonl"):
    r = json.loads(l)
    rows[r["pkg"]].append(r)

REACH_G = {  # f only inlines g; every affected shipped kernel calls g out of line from f; g registered
    "__hid_request": {"hid_alloc_report_buf"},
    "inet_csk_complete_hashdance": {"inet_csk_reqsk_queue_drop"},
    "inet_csk_reqsk_queue_drop_and_put": {"inet_csk_reqsk_queue_drop"},
    "netdev_nl_napi_dump_one": {"netdev_nl_napi_fill_one"},
    **{f: {"mptcp_schedule_work"} for f in ("__mptcp_data_acked", "__mptcp_subflow_push_pending", "mptcp_data_ready",
                                           "mptcp_retransmit_timer", "mptcp_subflow_shutdown", "mptcp_timeout_timer")}}
GLOBAL_OK = {"aa_may_manage_policy", "iscsi_encode_text_output", "tls_strp_msg_load"}  # shipped + LTSS source callers
ALGIF = ("algif_aead", "authenc-use-memcpy_sglist", "af_alg", "scatterwalk")
EP_FIX = "eventpoll-fix-ep_remove-struct-eventpoll-struct-file"


def reason(u, f, p, r, fm):
    if "net-skbuff-propagate-shared-frag-marker" in p:
        # no unit with a left-out 43503 change claims CVE-2026-43503 ("Fix for CVE-..." headers of every unit's
        # livepatch source read, 28 Nov); 26 of them claim CVE-2026-46300 with SUSE's pre-upstream pskb_copy patch,
        # which the unit's step set aside because it no longer applies after the 43503 patch (fixes-dropped.txt)
        return "OUTSIDE"
    if any(a in p for a in ALGIF):
        return "OWN_FORM"
    if "dst-fix-races" in p:
        return "OWN_FORM"
    if "tls-Fix-race-condition-in-tls_sw_cancel_work_tx" in p:
        return "OWN_FORM_JUDGEMENT"
    if "exfat-fix-double-free-in-delayed_free" in p:
        return "FAULT_PATH_ABSENT"
    if "af_unix-" in p and "Fix-garbage-collector" not in p:
        return "OUTSIDE"
    if "tls-fix-lockless-read-of-strp-msg_ready" in p:
        return "OUTSIDE"
    if ("eventpoll-" in p or "epoll-annotate" in p) and EP_FIX not in p:
        return "OUTSIDE"
    if "teql-Fix-double-free" in p and f == "dev_deactivate_many":
        return "CODEGEN"   # the hunk only removes dev_reset_queue; placed at the next line (some_qdisc_is_busy)
    if "Bluetooth-hci_event-Align-BR-EDR-JUST_WORKS" in p and f == "hci_user_confirm_request_evt":
        return "CALLERS"   # only reference: hci_ev_table, read only by hci_event_packet (registered, own table)
    return None


out_f, out_u = collections.Counter(), {}
openrows = []
for u in units:
    fm = {n(x) for x in res[u]["f_m"]}
    cls = set()
    for r in rows[u]:
        f = n(r["function"])
        if r["lines"] not in ("OWN", "INLINED") or f in ("init_module", "cleanup_module"):
            continue
        if f == "ip_vs_ftp_exit":
            c = {"EXIT"}
        elif cal.get((u, f)) == "REPLACED_CALLERS":
            c = {"CALLERS"}
        elif f in REACH_G and r["lines"] == "INLINED" and set(r["inlined"]) <= REACH_G[f] and not r["own_patches"]:
            c = {"REACH_G"}
        elif f in GLOBAL_OK:
            c = {"GLOBAL_CALLERS"}
        elif f == "__metadata_dst_init":
            c = {"OWN_FORM"}
        else:
            pats = set(r["own_patches"]) | {p for ps in r["inlined"].values() for p in ps}
            c = {reason(u, f, p, r, fm) or "OPEN" for p in pats}
        if any(x.startswith("OPEN") for x in c):
            openrows.append((u, f, sorted(c), r["own_patches"], list(r["inlined"])))
        cls |= c
        out_f[(tuple(sorted(c)), f)] += 1
    out_u[u] = tuple(sorted(cls)) or ("CODEGEN",)
print("units", len(units))
for k, v in collections.Counter(out_u.values()).most_common():
    print(v, k)
print("\nper function")
for k, v in sorted(out_f.items()):
    print(v, k)
print("\nOPEN rows", len(openrows))
for x in openrows[:40]:
    print(x)
json.dump(out_u, open("lines-v2/classify-partial.json", "w"), indent=0, sort_keys=True)

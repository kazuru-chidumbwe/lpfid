"""S48 cross-distribution check, step 2: one synthetic fix per target function. Each inserts barrier_nospec()
(Spectre-v1 hardening shape, an lfence on x86) before the first statement of the body that follows the function's
early return, on the same source line, so no line number moves. usage: mkpatches.py <linux tree> <outdir>"""
import difflib, os, sys

T, OUT = sys.argv[1], sys.argv[2]
# (patch name, file, function start, anchor statement inside the body)
TARGETS = [
    ("xd-put_pid", "kernel/pid.c", "void put_pid(struct pid *pid)", "\tns = pid->numbers[pid->level].ns;"),
    ("xd-check_object_size", "mm/usercopy.c", "void __check_object_size(",
     "\tcheck_bogus_address((const unsigned long)ptr, n, to_user);"),
    ("xd-icmp_global_allow", "net/ipv4/icmp.c", "bool icmp_global_allow(", "\tnow = jiffies;"),
    ("xd-module_address", "kernel/module/main.c", "struct module *__module_address(unsigned long addr)",
     "\tmodule_assert_mutex_or_preempt();"),
]
os.makedirs(OUT, exist_ok=True)
for name, rel, start, anchor in TARGETS:
    src = open(os.path.join(T, rel), encoding="latin1").read().split("\n")
    s = next((i for i, l in enumerate(src) if l.startswith(start)), None)
    if s is None:
        print(f"{name}: function not found"); continue
    e = next(i for i in range(s, len(src)) if src[i] == "}")
    hits = [i for i in range(s, e) if src[i] == anchor]
    if len(hits) != 1:
        print(f"{name}: anchor found {len(hits)} times in {rel}:{s + 1}-{e + 1}"); continue
    new = list(src)
    new[hits[0]] = "\tbarrier_nospec(); " + anchor.lstrip("\t")
    d = difflib.unified_diff([l + "\n" for l in src], [l + "\n" for l in new], "a/" + rel, "b/" + rel)
    open(os.path.join(OUT, name + ".patch"), "w", encoding="latin1").write("".join(d))
    print(f"{name}: {rel}:{hits[0] + 1}")

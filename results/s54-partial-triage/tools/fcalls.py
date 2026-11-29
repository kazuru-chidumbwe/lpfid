"""Relocation targets (calls and data) of one function in an ELF object, in order, and as a set.
usage: fcalls.py OBJ FUNC_PREFIX"""
import re, subprocess, sys
obj, pre = sys.argv[1], sys.argv[2]
out = subprocess.run(["objdump", "-dr", "--no-show-raw-insn", obj], capture_output=True, text=True).stdout
cur, seq = None, []
for line in out.splitlines():
    m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
    if m:
        cur = m.group(1); continue
    m = re.search(r"R_X86_64_\w+\s+(\S+)", line)
    if m and cur and (cur == pre or cur.startswith(pre + ".")):
        t = re.sub(r"[-+]0x[0-9a-f]+$", "", m.group(1))
        t = re.sub(r"\.(isra|constprop|part|cold)\.\d+", "", t)
        if not t.startswith((".text", "__fentry__", "__x86_", "__stack_chk", ".rodata", ".data", ".bss", "__tracepoint", "__SCT", ".LC")):
            seq.append(t)
print("calls/refs:", sorted(set(seq)))

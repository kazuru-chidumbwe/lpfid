"""Compare the opcode sequence of one function across ELF objects (difflib ratio), ignoring operands.
usage: opsim.py FUNC_PREFIX NAME=OBJ [NAME=OBJ ...]   (first object is the subject)"""
import difflib, re, subprocess, sys


def ops(obj, pre):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", obj], capture_output=True, text=True).stdout
    cur, seq = None, []
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            cur = m.group(1); continue
        if cur and (cur == pre or cur.startswith(pre + ".")) and not cur.endswith(".cold"):
            m = re.match(r"^\s+[0-9a-f]+:\s+(\S+)", line)
            if m:
                seq.append(m.group(1))
    return seq


pre = sys.argv[1]
objs = [a.split("=", 1) for a in sys.argv[2:]]
seqs = {n: ops(o, pre) for n, o in objs}
subj = objs[0][0]
for n, s in seqs.items():
    print(f"{n:10s} {len(s):5d} insns", end="")
    if n != subj:
        print(f"  similarity to {subj}: {difflib.SequenceMatcher(None, seqs[subj], s, autojunk=False).ratio():.3f}", end="")
    print()

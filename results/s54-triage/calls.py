"""List the direct call and jump targets of named functions in an ELF image (vmlinux or a .ko), and every function
in the image that calls a given target. usage: calls.py IMAGE --funcs f1,f2 --callers-of t1,t2"""
import argparse, re, subprocess, collections
ap = argparse.ArgumentParser()
ap.add_argument("image"); ap.add_argument("--funcs", default=""); ap.add_argument("--callers-of", default="")
a = ap.parse_args()
nm = subprocess.run(["nm", "-S", "--defined-only", a.image], capture_output=True, text=True).stdout.splitlines()
sym = {}
for l in nm:
    p = l.split()
    if len(p) == 4 and p[2] in "tTwW":
        sym.setdefault(p[3], (int(p[0], 16), int(p[1], 16)))
dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", a.image], capture_output=True, text=True).stdout
cur, calls = None, collections.defaultdict(collections.Counter)
for line in dis.splitlines():
    m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
    if m:
        cur = m.group(1); continue
    m = re.search(r"\s(call|jmp)\s+[0-9a-f]+ <([^+>]+)(\+0x[0-9a-f]+)?>", line)
    if cur and m and not m.group(3):
        calls[cur][m.group(2)] += 1
for f in filter(None, a.funcs.split(",")):
    print(f"== calls from {f}:", dict(calls.get(f, {})))
for t in filter(None, a.callers_of.split(",")):
    print(f"== callers of {t}:", sorted(c for c, cs in calls.items() if t in cs))

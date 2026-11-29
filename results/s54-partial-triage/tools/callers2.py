"""S54 partial rows, caller check v3 (28 Nov 2026; v2 + .smp_locks and body references are not address-taking). For every left-out function f that holds or inlines a changed line
(s54-lines-partial.jsonl, OWN or INLINED, not init/cleanup), in the unit's unpatched reference object O of f:
  GLOBAL        f is not a local symbol, so callers outside the object are possible (checked on shipped kernels);
  ADDRESS_TAKEN f's address is stored in data (a relocation to f outside any function body), so it can be called
                through a pointer;
  REPLACED_CALLERS every function whose code calls or references f is registered by the livepatch (the scorer's f_m),
                or is itself a left-out local function that passes this test, or lives in .init.text;
  UNREPLACED_CALLER otherwise (callers named).
Runs inside s54-builder-sle (binutils).  usage: python3 callers2.py /s54 > /s54/callers2-partial.jsonl"""
import json, os, re, subprocess, sys

S = sys.argv[1]
NORM = re.compile(r"\.(isra|constprop|part|cold|lto_priv|llvm)\.\d+")
norm = lambda n: NORM.sub("", re.sub(r"^\.text\.(unlikely\.|hot\.|startup\.)?", "", n))  # section symbols .text.<f> name f
res = {}
for l in open(os.path.join(S, "results.jsonl")):
    r = json.loads(l)
    if r.get("verdict") == "PARTIAL_HEADER" and r.get("verdict_full") == "SCOPE_CANDIDATE":
        res[r["pkg"]] = r
todo = {}
for l in open(os.path.join(S, os.environ.get("LINES", "s54-lines-partial.jsonl"))):   # v3.1: LINES= the corrected line step
    r = json.loads(l)
    if r["lines"] in ("OWN", "INLINED") and r["function"] not in ("init_module", "cleanup_module"):
        todo.setdefault(r["pkg"], []).append((r["function"], r["object"]))

cache = {}


def analyse(obj):
    if obj in cache:
        return cache[obj]
    syms, sect_of = {}, {}
    for line in subprocess.run(["objdump", "-t", obj], stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines():
        m = re.match(r"^[0-9a-f]+ (.)(.{6}) (\S+)\s+[0-9a-f]+\s+(\S+)$", line)
        if m and m.group(4) not in (".hidden",):
            name = norm(m.group(4))
            syms.setdefault(name, set()).add(m.group(1))
            sect_of.setdefault(name, set()).add(m.group(3))
    text_refs, data_refs, fn, sec = {}, set(), None, None
    for line in subprocess.run(["objdump", "-dr", "-j", ".text", "--no-show-raw-insn", obj] if False else
                               ["objdump", "-dr", "--no-show-raw-insn", obj],
                               stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines():
        m = re.match(r"^Disassembly of section (\S+):", line)
        if m:
            sec = m.group(1); fn = None; continue
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            fn = norm(m.group(1)); continue
        m = re.search(r"\sR_X86_64_\w+\s+([^\s+-]+)", line)
        if m and fn:
            text_refs.setdefault(norm(m.group(1)), set()).add((fn, sec))
    # relocations in data sections (not disassembled): objdump -r over all sections
    cur = None
    for line in subprocess.run(["objdump", "-r", obj], stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines():
        m = re.match(r"^RELOCATION RECORDS FOR \[(\S+)\]:", line)
        if m:
            cur = m.group(1); continue
        m = re.match(r"^[0-9a-f]+\s+R_X86_64_\w+\s+([^\s+-]+)([+-]0x[0-9a-f]+)?", line)
        # v3: a pointer to a function names its start (addend 0); a reference into the body (lock site, jump table,
        # unwind or patch-site table) does not take its address. .smp_locks lists lock-prefixed instructions.
        if m and m.group(2) and int(m.group(2), 16) != 0:
            continue
        if m and cur and ".smp_locks" not in cur and not cur.startswith((".rela.text", ".rela.init.text", ".rela.exit.text")) \
                and not cur.startswith(".text") and not cur.startswith(".init.text") and not cur.startswith(".exit.text") \
                and "__patchable_function_entries" not in cur and "orc_unwind" not in cur and ".debug" not in cur \
                and "__mcount_loc" not in cur and "discard" not in cur and "return_sites" not in cur and "call_sites" not in cur \
                and "ibt_endbr" not in cur and "retpoline" not in cur and "static_call" not in cur and "__jump_table" not in cur \
                and "__bug_table" not in cur and ".altinstr" not in cur and "__ex_table" not in cur and ".rela__" not in cur[:7]:
            data_refs.add((norm(m.group(1)), cur))
    cache[obj] = (syms, sect_of, text_refs, data_refs)
    return cache[obj]


for unit, items in sorted(todo.items()):
    r = res[unit]
    fm = {norm(x) for x in r.get("f_m", [])}
    left = {norm(f) for f, _ in items}
    for f, objrel in items:
        f = norm(f)
        obj = os.path.join(S, "out", unit, "all", "O", objrel)
        if not os.path.exists(obj):
            print(json.dumps({"pkg": unit, "function": f, "object": objrel, "v": "NO_OBJECT"})); continue
        syms, sect_of, text_refs, data_refs = analyse(obj)

        def check(g, seen):
            if g in seen:
                return []
            seen = seen | {g}
            t = syms.get(g, set())
            if not t or "g" in t:
                return [f"{g}: GLOBAL"]
            drefs = sorted({s for (n, s) in data_refs if n == g})
            if drefs:
                return [f"{g}: ADDRESS_TAKEN in {drefs[:3]}"]
            bad = []
            for (c, sec) in sorted(text_refs.get(g, set())):
                if c == g or c in fm or (sec or "").startswith((".init.text", ".exit.text")):
                    continue
                if c in left or c in syms:
                    sub = check(c, seen) if c in left else [f"{c}: not replaced"]
                    bad += sub
                    continue
                bad.append(f"{c}: not replaced")
            return bad

        why = check(f, frozenset())
        v = "REPLACED_CALLERS" if not why else ("GLOBAL" if why[0].endswith("GLOBAL") and why[0].startswith(f + ":")
                                                else ("ADDRESS_TAKEN" if "ADDRESS_TAKEN" in why[0] and why[0].startswith(f + ":")
                                                      else "UNREPLACED_CALLER"))
        print(json.dumps({"pkg": unit, "function": f, "object": objrel, "v": v, "why": why[:6]}))

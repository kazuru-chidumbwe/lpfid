"""S48 cross-distribution check, step 1: in a shipped vmlinux, list .part clones that carry their own fentry site
(their entry, or entry + 4 after endbr64, is in __mcount_loc) and the parent that calls them.
usage: part_survey.py <vmlinux> [name ...]   (names: print these symbols' clone status too)"""
import sys, struct, collections
from elftools.elf.elffile import ELFFile

f = ELFFile(open(sys.argv[1], "rb"))
syms = [s for s in f.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
byname = collections.defaultdict(list)
for s in syms:
    byname[s.name].append(s)
st = {s.name: s["st_value"] for s in f.get_section_by_name(".symtab").iter_symbols()
      if s.name in ("__start_mcount_loc", "__stop_mcount_loc")}
mc = set()
lo, hi = st.get("__start_mcount_loc"), st.get("__stop_mcount_loc")
for sec in f.iter_sections():
    a, n = sec["sh_addr"], sec["sh_size"]
    if lo is not None and a <= lo < a + n and sec["sh_type"] != "SHT_NOBITS":
        d = sec.data()[lo - a:hi - a]
        mc = {v for (v,) in struct.iter_unpack("<Q", d)}
        break
parts = [s for s in syms if ".part." in s.name]
traced = [s for s in parts if s["st_value"] in mc or s["st_value"] + 4 in mc]
print(f"{sys.argv[1]}: functions {len(syms)}, mcount sites {len(mc)}, .part clones {len(parts)}, "
      f"with own fentry {len(traced)}")
for name in sys.argv[2:]:
    for s in byname.get(name, []) + [x for x in parts if x.name.startswith(name + ".part.")]:
        print(f"  {s.name} size {s['st_size']} fentry {s['st_value'] in mc or s['st_value'] + 4 in mc}")
small = []
for s in traced:
    base = s.name.split(".part.")[0]
    for p in byname.get(base, []):
        if p["st_size"] <= 40:
            small.append((base, p["st_size"], s["st_size"]))
print(f"traced clones whose parent is a small wrapper (<= 40 bytes): {len(small)}")
for b, ps, cs in sorted(small)[:400]:
    print(f"  W {b} {ps} {cs}")

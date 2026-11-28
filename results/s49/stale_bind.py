#!/usr/bin/env python3
"""S49 stale-binding scan: livepatch relocations that bind a reference to the target's copy of a function the module
itself carries.

A generator includes a local function in a module because the function changed (or is new). If a reference in the
module still resolves, through a `.klp.rela.<obj>.*` relocation, to `.klp.sym.<obj>.<name>,<pos>` while the module
defines its own `<name>`, the reference reaches the original copy and the module's changed copy is never called
(openEuler 22.03-SP4 ACC-1-6 AArch64: `padata_free_shell` -> vmlinux's `padata_free_shell.part.0`).

Usage: stale_bind.py <file listing .ko paths> > out.jsonl
Per module one JSON line: path, sha256, format (klp / no-klp-rela), defined functions, and every stale relocation
(relocation section, offset, type, target object, name, position).
"""
import hashlib, json, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


def scan(path):
    rec = {"path": path, "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest()}
    with open(path, "rb") as f:
        e = ELFFile(f)
        st = e.get_section_by_name(".symtab")
        syms = list(st.iter_symbols()) if st else []
        defs = {s.name for s in syms if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int)
                and s["st_size"] and s.name}
        klp = [s for s in e.iter_sections() if isinstance(s, RelocationSection) and s.name.startswith(".klp.rela.")]
        rec["format"] = "klp" if klp else "no-klp-rela"
        rec["defined_functions"] = len(defs)
        stale = []
        for sec in klp:
            for r in sec.iter_relocations():
                n = syms[r["r_info_sym"]].name
                if not n.startswith(".klp.sym."):
                    continue
                body = n[len(".klp.sym."):]
                obj, _, rest = body.partition(".")
                name, _, pos = rest.rpartition(",")
                if name in defs:
                    stale.append({"section": sec.name, "offset": r["r_offset"], "type": r["r_info_type"],
                                  "object": obj, "name": name, "pos": pos})
        rec["stale"] = stale
    return rec


def main():
    seen = set()
    for line in open(sys.argv[1]):
        p = line.strip()
        if not p:
            continue
        try:
            rec = scan(p)
        except Exception as ex:  # noqa: BLE001
            print(json.dumps({"path": p, "error": repr(ex)}), flush=True)
            continue
        if rec["sha256"] in seen:
            continue
        seen.add(rec["sha256"])
        print(json.dumps(rec), flush=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""S50 Part D: the `dropentry` operator (internal/S50-PREREG-2026-11-15.md).

Removes entry k of a module's table of replaced functions and keeps the code it names, the shape of the shipped
openEuler fault.
  kpatch-built:  .kpatch.funcs, 56-byte struct kpatch_patch_func records. Later records move down by 56, the freed
                 last slot is zeroed, the entry's relocations leave .rela.kpatch.funcs (later ones move down),
                 __kpatch_funcs_end drops by 56, so the patch hook iterates one record fewer.
  klp-build:     .init.klp_funcs, 24-byte struct klp_func_ext records, grouped per object by the funcs pointer and
                 nr_funcs (offset 56) of each 64-byte struct klp_object_ext in .init.klp_objects. Within the
                 object's range later records move down by 24, the freed slot is zeroed, relocations follow, and
                 nr_funcs drops by one.
Section sizes and file layout stay; only section contents, the shrunk relocation section's size and one symbol or
count change.

Usage: dropentry_mutate.py count <in.ko>            -> number of entries
       dropentry_mutate.py drop <in.ko> <k> <out.ko>  -> JSON with the dropped entry's names
"""
import json, struct, sys

SHDR = "<IIQQQQIIQQ"


class Elf:
    def __init__(self, path):
        self.d = bytearray(open(path, "rb").read())
        d = self.d
        assert d[:4] == b"\x7fELF" and d[4] == 2 and d[5] == 1, "ELF64 little-endian only"
        shoff, = struct.unpack_from("<Q", d, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3A)
        assert shentsize == 64
        self.shoff = shoff
        self.sh = [list(struct.unpack_from(SHDR, d, shoff + i * 64)) for i in range(shnum)]
        ss = self.sh[shstrndx]
        self.names = [self.cstr(ss[4] + s[0]) for s in self.sh]
        self.symtab = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        self.strtab = self.sh[self.symtab][6]

    def cstr(self, off):
        return bytes(self.d[off:self.d.index(b"\0", off)]).decode()

    def sec(self, name):
        return self.names.index(name) if name in self.names else None

    def rela_for(self, i):
        return next((j for j, s in enumerate(self.sh) if s[1] == 4 and s[7] == i), None)

    def relas(self, ri):
        s = self.sh[ri]
        return [list(struct.unpack_from("<QQq", self.d, s[4] + 24 * n)) for n in range(s[5] // 24)]

    def put_relas(self, ri, rows):
        s = self.sh[ri]
        assert len(rows) * 24 <= s[5]
        for n, r in enumerate(rows):
            struct.pack_into("<QQq", self.d, s[4] + 24 * n, *r)
        s[5] = len(rows) * 24
        struct.pack_into(SHDR, self.d, self.shoff + ri * 64, *s)

    def sym(self, idx):
        so = self.sh[self.symtab][4] + 24 * idx
        st_name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", self.d, so)
        return {"name": self.cstr(self.sh[self.strtab][4] + st_name), "shndx": shndx, "value": value, "off": so,
                "type": info & 0xF}

    def target_name(self, r):
        """Function name a relocation points at (symbol, or the function covering a section symbol + addend)."""
        y = self.sym(r[1] >> 32)
        if y["type"] != 3:   # not STT_SECTION
            return y["name"]
        nsym = self.sh[self.symtab][5] // 24
        want = (y["shndx"], y["value"] + r[2])
        for i in range(nsym):
            z = self.sym(i)
            if z["type"] == 2 and (z["shndx"], z["value"]) == want:
                return z["name"]
        return f"{self.names[y['shndx']]}+{r[2]:#x}"

    def string_at(self, r):
        y = self.sym(r[1] >> 32)
        return self.cstr(self.sh[y["shndx"]][4] + y["value"] + r[2])


def layout(e):
    f = e.sec(".kpatch.funcs")
    if f is not None:
        return "kpatch", f
    f = e.sec(".init.klp_funcs")
    if f is not None:
        return "klp", f
    raise SystemExit("no table of replaced functions")


def klp_objects(e, f):
    o = e.sec(".init.klp_objects")
    ro = e.rela_for(o)
    objs = []
    for i in range(e.sh[o][5] // 64):
        r = next(r for r in e.relas(ro) if r[0] == 64 * i + 8)
        y = e.sym(r[1] >> 32)
        assert y["shndx"] == f, "funcs pointer outside .init.klp_funcs"
        start = y["value"] + r[2]
        n, = struct.unpack_from("<I", e.d, e.sh[o][4] + 64 * i + 56)
        objs.append((i, start, n))
    return o, objs


def count(path):
    e = Elf(path)
    kind, f = layout(e)
    if kind == "kpatch":
        return e.sh[f][5] // 56
    return sum(n for _, _, n in klp_objects(e, f)[1])


def drop(path, k, out):
    e = Elf(path)
    kind, f = layout(e)
    rf = e.rela_for(f)
    rows = e.relas(rf)
    base = e.sh[f][4]
    if kind == "kpatch":
        size = 56
        n = e.sh[f][5] // size
        assert 0 <= k < n
        lo, hi = 0, n * size                          # range that shifts
        start = k * size
    else:
        size = 24
        o, objs = klp_objects(e, f)
        acc = 0
        for i, s, n in objs:
            if k < acc + n:
                j = k - acc
                lo, hi, start, obj_i = s, s + n * size, s + j * size, i
                break
            acc += n
        else:
            raise SystemExit("k out of range")
    mine = [r for r in rows if start <= r[0] < start + size]
    if kind == "kpatch":
        new_func = e.target_name(next(r for r in mine if r[0] == start))        # new_addr
        name = e.string_at(next(r for r in mine if r[0] == start + 40))         # name
    else:
        name = e.string_at(next(r for r in mine if r[0] == start))              # old_name
        new_func = e.target_name(next(r for r in mine if r[0] == start + 8))    # new_func
    kept = []
    for r in rows:
        if start <= r[0] < start + size:
            continue
        if start + size <= r[0] < hi:
            r = [r[0] - size, r[1], r[2]]
        kept.append(r)
    kept.sort(key=lambda r: r[0])
    tail = bytes(e.d[base + start + size:base + hi])
    e.d[base + start:base + hi - size] = tail
    e.d[base + hi - size:base + hi] = bytes(size)
    e.put_relas(rf, kept)
    if kind == "kpatch":
        nsym = e.sh[e.symtab][5] // 24
        end = next(e.sym(i) for i in range(nsym) if e.sym(i)["name"] == "__kpatch_funcs_end")
        struct.pack_into("<Q", e.d, end["off"] + 8, end["value"] - size)
    else:
        off = e.sh[o][4] + 64 * obj_i + 56
        nf, = struct.unpack_from("<I", e.d, off)
        struct.pack_into("<I", e.d, off, nf - 1)
    open(out, "wb").write(e.d)
    return {"format": kind, "k": k, "dropped_name": name, "dropped_new_func": new_func,
            "relocs_removed": len(mine)}


if __name__ == "__main__":
    if sys.argv[1] == "count":
        print(count(sys.argv[2]))
    else:
        print(json.dumps(drop(sys.argv[2], int(sys.argv[3]), sys.argv[4])))

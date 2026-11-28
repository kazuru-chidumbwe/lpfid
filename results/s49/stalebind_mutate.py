#!/usr/bin/env python3
"""S49 addendum m: the `stalebind` operator.

Rewrites one call relocation of an unmodified module (a site from stalebind_sites.py) so that it binds the kernel's
copy of a function the module itself carries: the entry leaves its ordinary relocation section and is added to
`.klp.rela.<obj>.<text section>` against a new symbol `.klp.sym.<obj>.<callee>,0` (st_shndx SHN_LIVEPATCH).
Nothing else changes; new section contents and the section header table are appended to the file.

Usage: stalebind_mutate.py <in.ko> <site-json> <out.ko> [obj]
"""
import json, struct, sys

SHDR = "<IIQQQQIIQQ"   # name type flags addr offset size link info addralign entsize
SHN_LIVEPATCH = 0xFF20
SHF_ALLOC, SHF_INFO_LINK, SHF_RELA_LIVEPATCH = 0x2, 0x40, 0x00100000


def cstr(buf, off):
    return bytes(buf[off:buf.index(b"\0", off)]).decode()


def mutate(src, site, dst, obj="vmlinux"):
    d = bytearray(open(src, "rb").read())
    assert d[:4] == b"\x7fELF" and d[4] == 2 and d[5] == 1, "ELF64 little-endian only"
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    assert e_shentsize == 64 and 0 < e_shnum < 0xFF00 and e_shstrndx != 0xFFFF
    sh = [list(struct.unpack_from(SHDR, d, e_shoff + i * 64)) for i in range(e_shnum)]
    body = lambda s: bytes(d[s[4]:s[4] + s[5]])
    shstr = bytearray(body(sh[e_shstrndx]))
    names = [cstr(shstr, s[0]) for s in sh]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    strtab = sh[symtab][6]
    ri = names.index(site["rela"])
    rela = bytearray(body(sh[ri]))
    r_offset, r_info, r_addend = struct.unpack_from("<QQq", rela, site["i"] * 24)
    assert r_offset == site["offset"] and (r_info & 0xFFFFFFFF) == site["type"], "site does not match the module"
    strs = bytearray(body(sh[strtab]))
    syms = bytearray(body(sh[symtab]))
    old_sym = r_info >> 32
    assert cstr(strs, struct.unpack_from("<I", syms, old_sym * 24)[0]) == site["callee"]

    # new livepatch symbol
    st_name = len(strs)
    strs += f".klp.sym.{obj}.{site['callee']},0".encode() + b"\0"
    new_sym = len(syms) // 24
    syms += struct.pack("<IBBHQQ", st_name, 0x12, 0, SHN_LIVEPATCH, 0, 0)   # GLOBAL FUNC, as kpatch writes position 0

    # the entry leaves its ordinary section
    del rela[site["i"] * 24:site["i"] * 24 + 24]
    entry = struct.pack("<QQq", r_offset, (new_sym << 32) | site["type"], r_addend)

    target = sh[ri][7]
    kname = f".klp.rela.{obj}.{names[target]}"
    created = kname not in names
    if not created:
        ki = names.index(kname)
        krela = bytearray(body(sh[ki])) + entry
    else:
        ki = len(sh)
        tmpl = next((s for n, s in zip(names, sh) if n.startswith(".klp.rela.")), None)
        flags = tmpl[2] if tmpl else (SHF_ALLOC | SHF_INFO_LINK | SHF_RELA_LIVEPATCH)
        sh.append([len(shstr), 4, flags, 0, 0, 0, symtab, target, 8, 24])
        shstr += kname.encode() + b"\0"
        names.append(kname)
        krela = bytearray(entry)

    def put(i, blob):
        while len(d) % 8:
            d.append(0)
        sh[i][4], sh[i][5] = len(d), len(blob)
        d.extend(blob)

    # the shrunk ordinary section stays in place
    d[sh[ri][4]:sh[ri][4] + len(rela)] = rela
    sh[ri][5] = len(rela)
    put(strtab, strs)
    put(symtab, syms)
    put(e_shstrndx, shstr)
    put(ki, krela)
    while len(d) % 8:
        d.append(0)
    struct.pack_into("<Q", d, 0x28, len(d))
    struct.pack_into("<H", d, 0x3C, len(sh))
    for s in sh:
        d.extend(struct.pack(SHDR, *s))
    open(dst, "wb").write(d)
    return {"klp_rela": kname, "symbol": f".klp.sym.{obj}.{site['callee']},0", "new_section": created}


if __name__ == "__main__":
    site = json.loads(sys.argv[2])
    print(json.dumps(mutate(sys.argv[1], site, sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "vmlinux")))

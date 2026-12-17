#!/usr/bin/env python3
"""Differential semantic check of an unflattened lib against the original.

usage: verify_unfl.py <orig.so> <patched.so> <func_hex>[,...] [--seeds N] [--maxn N]

Each function is emulated from its entry in both images under identical environments
(registers, memory pages filled deterministically per page, every call/svc stubbed with a
deterministic return value).  The observable event stream -- calls (target, x0..x3),
syscalls (x8, x0..x2), memory writes (addr, size, value) and the return value -- must be
identical.  The dispatcher only moves the state register, so any wrong edge shows up as a
diverging stream.  Runs that hit the instruction limit are compared on the common prefix.
"""
import sys, struct, hashlib, lief
from capstone import *
from capstone.arm64 import *
from unicorn import *
from unicorn.arm64_const import *
from unicorn import arm64_const

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = False
XR = [getattr(arm64_const, 'UC_ARM64_REG_X%d' % i) for i in range(29)] + [UC_ARM64_REG_X29, UC_ARM64_REG_X30]

def det(seed, *k):
    h = hashlib.blake2b(repr((seed,) + k).encode(), digest_size=8).digest()
    return struct.unpack('<Q', h)[0]

class Img:
    def __init__(s, path):
        e = lief.parse(path)
        s.data = open(path, 'rb').read()
        s.segs = [(g.virtual_address, g.virtual_size, g.file_offset, g.physical_size) for g in e.segments if g.type == lief.ELF.Segment.TYPE.LOAD]
        s.rel = {r.address: r.addend for r in e.relocations if str(r.type).endswith('RELATIVE')}
        s.opq = set(sym.value for sym in e.symbols if sym.name[:2] in ('x.', 'y.') and sym.value)
        s.secs = [(x.name, x.virtual_address, x.size) for x in e.sections]
        s.hi = (max(v + vs for v, vs, _, _ in s.segs) + 0xfffff) & ~0xfff

STACK = 0x70000000
COV = set(); SITES = set()
def run(img, ea, seed, maxn, mode, init=None):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0, img.hi)
    for v, vs, fo, fs in img.segs: uc.mem_write(v, img.data[fo:fo + fs])
    def fill(page, n):
        if mode == 'zero': return b'\0' * n
        if mode == 'ones': return b'\xff' * n
        out = bytearray()
        k = 0
        while len(out) < n:
            out += struct.pack('<Q', det(seed, page, k)); k += 1
        return bytes(out[:n])
    for nm, va, sz in img.secs:
        if nm in ('.data', '.bss') and sz: uc.mem_write(va, fill(va, sz))
    for a, ad in img.rel.items(): uc.mem_write(a, struct.pack('<Q', ad))
    for a in img.opq: uc.mem_write(a, b'\0\0\0\0')
    uc.mem_map(STACK - 0x100000, 0x200000)
    uc.mem_write(STACK - 0x100000, fill(STACK, 0x200000))
    uc.mem_map(0x31000000, 0x1000); uc.mem_write(0x31000000, fill(0x31000000, 0x1000))
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, 0x31000000)
    for k in range(29):
        v = det(seed, 'reg', k)
        if mode == 'zero': v = 0
        if k < 8 and mode != 'zero': v = 0x40000000 + (det(seed, 'arg', k) & 0x0fff_f000)   # pointer-ish args
        uc.reg_write(XR[k], v)
    uc.reg_write(UC_ARM64_REG_SP, STACK)
    if init is not None:
        regs, sp, keep, randomize = init
        for k in range(31):
            if not randomize or k in keep or k == 29: uc.reg_write(XR[k], regs[k])
        uc.reg_write(UC_ARM64_REG_SP, sp)
    uc.reg_write(UC_ARM64_REG_X30, 0xdead0000)
    ev = []; st = {'n': 0, 'calls': 0}
    def unm(uc, acc, addr, size, val, ud):
        p = addr & ~0xfff
        if p < 0x10000: return False
        try: uc.mem_map(p, 0x1000); uc.mem_write(p, fill(p, 0x1000))
        except UcError: return False
        return True
    def wr(uc, acc, addr, size, val, ud):
        if STACK - 0x100000 <= addr < STACK + 0x100000 or addr >= img.hi or addr < img.hi:
            ev.append(('w', addr, size, val & ((1 << (8 * size)) - 1)))
    def code(uc, a, sz, ud):
        st['n'] += 1
        if a in SITES: COV.add(a)
        if a == 0xdead0000:
            ev.append(('ret', uc.reg_read(UC_ARM64_REG_X0))); uc.emu_stop(); return
        if st['n'] > maxn: ev.append(('limit',)); uc.emu_stop(); return
        b = uc.mem_read(a, 4)
        w = struct.unpack('<I', b)[0]
        if (w & 0xfc000000) == 0x94000000 or (w & 0xfffffc1f) == 0xd63f0000:   # bl / blr
            if (w & 0xfc000000) == 0x94000000:
                off = w & 0x3ffffff
                if off & 0x2000000: off -= 1 << 26
                t = a + off * 4
            else:
                t = uc.reg_read(XR[(w >> 5) & 31])
            args = tuple(uc.reg_read(XR[k]) for k in range(4))
            st['calls'] += 1
            ev.append(('call', t, args))
            uc.reg_write(UC_ARM64_REG_X0, det(seed, 'ret', st['calls']) & 0xffff if mode != 'rand' else det(seed, 'ret', st['calls']))
            uc.reg_write(UC_ARM64_REG_PC, a + 4); return
        if (w & 0xffe0001f) == 0xd4000001:   # svc
            st['calls'] += 1
            ev.append(('svc', uc.reg_read(XR[8]), tuple(uc.reg_read(XR[k]) for k in range(3))))
            uc.reg_write(UC_ARM64_REG_X0, det(seed, 'ret', st['calls']) & 0xff)
            uc.reg_write(UC_ARM64_REG_PC, a + 4); return
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unm)
    uc.hook_add(UC_HOOK_MEM_WRITE, wr)
    uc.hook_add(UC_HOOK_CODE, code)
    try: uc.emu_start(ea, 1 << 60, count=maxn + 100)
    except UcError as e: ev.append(('crash', str(e), uc.reg_read(UC_ARM64_REG_PC) < img.hi))
    return ev, st['n']

def compare(e1, e2):
    lim1 = e1 and e1[-1] == ('limit',); lim2 = e2 and e2[-1] == ('limit',)
    a = e1[:-1] if lim1 else e1; b = e2[:-1] if lim2 else e2
    # crash pc differs legitimately only in address; compare kind
    def norm(e): return [x if x[0] != 'crash' else ('crash',) for x in e]
    a, b = norm(a), norm(b)
    n = min(len(a), len(b))
    for k in range(n):
        if a[k] != b[k]: return False, k, a[k], b[k]
    if len(a) != len(b):
        if (lim1 and len(a) < len(b)) or (lim2 and len(b) < len(a)): return True, n, None, None
        return False, n, a[n] if n < len(a) else None, b[n] if n < len(b) else None
    return True, n, None, None

def local(io, ip, ctxf, seeds, maxn, only=None):
    import json
    J = json.load(open(ctxf))
    bad = {}; tot = {}
    for flo, start, site in J['starts']:
        fk = '%x' % flo
        if only and fk not in only: continue
        C = J['ctx'][fk]
        keep = set(C['dregs'])
        for sd in range(seeds):
            mode = 'rand' if sd >= 2 else ['rand', 'zero'][sd]
            init = (C['regs'], C['sp'], keep, sd % 2 == 1 or sd >= 4)
            e1, n1 = run(io, start, 1000 + sd, maxn, mode, init)
            e2, n2 = run(ip, start, 1000 + sd, maxn, mode, init)
            ok, k, x, y = compare(e1, e2)
            tot[fk] = tot.get(fk, 0) + 1
            if not ok:
                bad.setdefault(fk, []).append((start, site, sd, k, x, y))
                print('  %s start %#x site %#x seed %d DIFF at %d: orig=%s patched=%s' % (fk, start, site, sd, k, x, y), flush=True)
    for fk in sorted(tot):
        print('local %s %s runs=%d diffs=%d sites_bad=%s' % (fk, 'OK' if fk not in bad else 'FAIL', tot[fk], len(bad.get(fk, [])),
              sorted(set('%x' % b[1] for b in bad.get(fk, [])))))
    return bad

def main():
    if sys.argv[1] == '--local':
        o, p = sys.argv[2], sys.argv[3]
        only = set(sys.argv[4].split(',')) if len(sys.argv) > 4 and not sys.argv[4].startswith('-') else None
        seeds = int(sys.argv[sys.argv.index('--seeds') + 1]) if '--seeds' in sys.argv else 6
        maxn = int(sys.argv[sys.argv.index('--maxn') + 1]) if '--maxn' in sys.argv else 8000
        b = local(Img(o), Img(p), p + '.ctx.json', seeds, maxn, only)
        sys.exit(1 if b else 0)
    o, p, fl = sys.argv[1], sys.argv[2], sys.argv[3]
    seeds = 12; maxn = 400000
    if '--seeds' in sys.argv: seeds = int(sys.argv[sys.argv.index('--seeds') + 1])
    if '--maxn' in sys.argv: maxn = int(sys.argv[sys.argv.index('--maxn') + 1])
    io, ip = Img(o), Img(p)
    import os
    sitef = p + '.sites'
    allsites = {}
    if os.path.exists(sitef):
        for l in open(sitef):
            f_, a_ = l.split(); allsites.setdefault(int(f_, 16), set()).add(int(a_, 16))
    allok = True
    for f in fl.split(','):
        ea = int(f, 16); bad = 0; tot = 0; info = []
        SITES.clear(); SITES.update(allsites.get(ea, ())); COV.clear()
        for sd in range(seeds):
            mode = ['rand', 'zero', 'ones'][sd % 3] if sd < 3 else 'rand'
            e1, n1 = run(io, ea, sd, maxn, mode)
            sv = set(SITES); SITES.clear()
            e2, n2 = run(ip, ea, sd, maxn, mode)
            SITES.update(sv)
            ok, k, x, y = compare(e1, e2)
            tot += 1
            info.append('%d:%s/%d/%d/%d' % (sd, 'ok' if ok else 'DIFF', len(e1), n1, n2))
            if not ok:
                bad += 1
                print('  %#x seed %d DIFF at event %d: orig=%s patched=%s' % (ea, sd, k, x, y))
        print('%#x %s %d/%d  patched-sites executed %d/%d  %s' % (ea, 'OK' if not bad else 'FAIL', tot - bad, tot, len(COV), len(SITES), ' '.join(info)))
        allok &= not bad
    sys.exit(0 if allok else 1)

if __name__ == '__main__':
    main()

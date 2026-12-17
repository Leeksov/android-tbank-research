#!/usr/bin/env python3
"""OLLVM register-state CFF unflattener for AArch64 (MIAF libi.so).

usage: ollvm_unflatten.py <in.so> <out.so> <log> <start:end> [<start:end> ...]   (hex)

Design:
  * generic emulation harness with stop reasons (call skip, stop at dispatcher head,
    stop at any `until` set), memory/registers re-randomised per run (7 envs);
  * several dispatcher heads per function (each with its own state register);
  * blocks whose state comes from a predecessor ("phi"): backward path emulation;
    if every path gives the same constant -> plain patch; if different per
    predecessor -> the block is cloned into a cave per predecessor and the
    predecessor's edge is redirected to the clone (PC-relative insns relocated);
  * blocks that are themselves case targets of state v get w_state = v on entry
    from the dispatcher (loop-through-same-state);
  * csel/cset/csinc with operands resolved by emulation; flags-preserving checks;
  * `b.cond H`/`cbz H` etc. sites: the taken edge goes to a trampoline;
  * state->case resolved both in end-of-block context and in prologue context;
    disagreement => unresolved (never guess).
"""
import sys, struct, random, lief
from capstone import *
from capstone.arm64 import *
from unicorn import *
from unicorn.arm64_const import *
from unicorn import arm64_const

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
CC = {'eq': 0, 'ne': 1, 'hs': 2, 'cs': 2, 'lo': 3, 'cc': 3, 'mi': 4, 'pl': 5, 'vs': 6, 'vc': 7, 'hi': 8, 'ls': 9, 'ge': 10, 'lt': 11, 'gt': 12, 'le': 13}
INV = {'eq': 'ne', 'ne': 'eq', 'hs': 'lo', 'cs': 'lo', 'lo': 'hs', 'cc': 'hs', 'mi': 'pl', 'pl': 'mi', 'vs': 'vc', 'vc': 'vs', 'hi': 'ls', 'ls': 'hi', 'ge': 'lt', 'lt': 'ge', 'gt': 'le', 'le': 'gt'}
def enc_b(pc, t):
    d = (t - pc) >> 2
    assert -(1 << 25) <= d < (1 << 25)
    return struct.pack('<I', 0x14000000 | (d & 0x3ffffff))
def enc_bl(pc, t): return struct.pack('<I', 0x94000000 | (((t - pc) >> 2) & 0x3ffffff))
def enc_bc(pc, t, cc):
    d = (t - pc) >> 2
    assert -(1 << 18) <= d < (1 << 18)
    return struct.pack('<I', 0x54000000 | ((d & 0x7ffff) << 5) | CC[cc])

FLAGW = {ARM64_INS_CMP, ARM64_INS_CMN, ARM64_INS_TST, ARM64_INS_ADDS, ARM64_INS_SUBS, ARM64_INS_ANDS,
         ARM64_INS_CCMP, ARM64_INS_CCMN, ARM64_INS_BICS, ARM64_INS_ADCS, ARM64_INS_SBCS, ARM64_INS_NEGS, ARM64_INS_NGCS,
         ARM64_INS_FCMP, ARM64_INS_FCMPE, ARM64_INS_FCCMP, ARM64_INS_FCCMPE}
CSELS = {ARM64_INS_CSEL, ARM64_INS_CSINC, ARM64_INS_CSINV, ARM64_INS_CSNEG, ARM64_INS_CSET, ARM64_INS_CSETM, ARM64_INS_CINC}
BRS = (ARM64_INS_B, ARM64_INS_CBZ, ARM64_INS_CBNZ, ARM64_INS_TBZ, ARM64_INS_TBNZ, ARM64_INS_RET, ARM64_INS_BR)

class Img:
    def __init__(s, path):
        s.elf = lief.parse(path)
        s.data = bytearray(open(path, 'rb').read())
        s.orig = bytes(s.data)
        s.segs = [(g.virtual_address, g.virtual_size, g.file_offset, g.physical_size) for g in s.elf.segments if g.type == lief.ELF.Segment.TYPE.LOAD]
        s.rel = {r.address: r.addend for r in s.elf.relocations if str(r.type).endswith('RELATIVE')}
        s.opq = set()
        for sym in s.elf.symbols:
            if sym.name[:2] in ('x.', 'y.') and sym.value: s.opq.add(sym.value)
        s.secs = [(x.name, x.virtual_address, x.size) for x in s.elf.sections]
    def off(s, va):
        for v, vs, fo, fs in s.segs:
            if v <= va < v + fs: return fo + va - v
        return None
    def read(s, va, n):
        o = s.off(va); return bytes(s.orig[o:o + n]) if o is not None else None

def insns(img, a, b): return list(md.disasm(img.read(a, b - a), a))
def is_b(i): return i.id == ARM64_INS_B and len(i.operands) == 1 and i.cc in (ARM64_CC_INVALID, ARM64_CC_AL)
def is_bcond(i): return i.id == ARM64_INS_B and i.cc not in (ARM64_CC_INVALID, ARM64_CC_AL)
def tgt(i): return i.operands[-1].imm
def is_cbr(i): return is_bcond(i) or i.id in (ARM64_INS_CBZ, ARM64_INS_CBNZ, ARM64_INS_TBZ, ARM64_INS_TBNZ)

def build_blocks(ins, lo, hi, extra_leads=()):
    lead = {lo} | set(extra_leads); byaddr = {i.address: i for i in ins}
    for i in ins:
        if i.id in BRS:
            lead.add(i.address + 4)
            if i.id not in (ARM64_INS_RET, ARM64_INS_BR) and i.operands and i.operands[-1].type == ARM64_OP_IMM:
                t = tgt(i)
                if lo <= t < hi: lead.add(t)
    lead = sorted(x for x in lead if lo <= x < hi)
    blocks = {}
    for k, a in enumerate(lead):
        e = lead[k + 1] if k + 1 < len(lead) else hi
        bl = [byaddr[x] for x in range(a, e, 4) if x in byaddr]
        if bl: blocks[a] = bl
    return blocks

XR = [getattr(arm64_const, 'UC_ARM64_REG_X%d' % i) for i in range(29)] + [arm64_const.UC_ARM64_REG_X29, arm64_const.UC_ARM64_REG_X30]
def regidx(reg):
    n = md.reg_name(reg)
    if n in ('wzr', 'xzr'): return None
    if n in ('fp', 'x29', 'w29'): return 29
    if n in ('lr', 'x30', 'w30'): return 30
    if n[0] in 'wx' and n[1:].isdigit(): return int(n[1:])
    return None
def rval(uc, reg):
    k = regidx(reg)
    return 0 if k is None else uc.reg_read(XR[k]) & 0xffffffff

MODES = ['rand', 'zero', 'rand', 'ones', 'rand', 'one', 'rand']
SEEDS = list(range(7))

class Emu:
    STACK = 0x70000000
    def __init__(s, img):
        s.img = img
        s.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        hi = max(v + vs for v, vs, _, _ in img.segs)
        s.imghi = (hi + 0xfffff) & ~0xfff
        s.uc.mem_map(0, s.imghi)
        s.uc.mem_map(s.STACK - 0x100000, 0x200000)
        s.uc.mem_map(0x31000000, 0x1000)
        s.uc.reg_write(UC_ARM64_REG_TPIDR_EL0, 0x31000000)
        s.uc.hook_add(UC_HOOK_MEM_UNMAPPED, s._unmapped)
        # one permanent code hook (TB cache would otherwise skip hooks added later)
        s.cb = None
        s.uc.hook_add(UC_HOOK_CODE, s._code)
        s.mode = 'rand'; s.rng = random.Random(1)
        s.reset_mem('zero', random.Random(0))
    def _code(s, uc, a, sz, ud):
        if s.cb is not None: s.cb(uc, a, sz, ud)
    def _unmapped(s, uc, acc, addr, size, val, ud):
        p = addr & ~0xfff
        if p < 0x1000: return False   # NULL page: treat as crash
        try:
            uc.mem_map(p, 0x1000)
            uc.mem_write(p, s.fill(0x1000))
        except UcError: return False
        return True
    def fill(s, n):
        m = s.mode
        if m == 'rand': return s.rng.randbytes(n)
        return {'zero': b'\0', 'ones': b'\xff', 'one': b'\x01'}[m] * n
    def reset_mem(s, mode, rng):
        uc = s.uc; img = s.img
        s.mode = mode; s.rng = rng
        for (b0, e0, pr) in list(uc.mem_regions()):
            if b0 >= s.imghi and not (s.STACK - 0x100000 <= b0 < s.STACK + 0x100000) and b0 != 0x31000000:
                try: uc.mem_unmap(b0, e0 - b0 + 1)
                except UcError: pass
        for v, vs, fo, fs in img.segs: uc.mem_write(v, bytes(img.orig[fo:fo + fs]))
        for nm, va, sz in img.secs:
            if nm in ('.data', '.bss') and sz: uc.mem_write(va, s.fill(sz))
        uc.mem_write(s.STACK - 0x100000, s.fill(0x200000))
        for ra_, ad_ in img.rel.items(): uc.mem_write(ra_, struct.pack('<Q', ad_))
        for oa in img.opq: uc.mem_write(oa, b'\0\0\0\0')
        uc.mem_write(0x31000000, s.fill(0x1000))

class Fn:
    def __init__(s, img, lo, hi, emu, log):
        s.img, s.lo, s.hi, s.emu, s.log = img, lo, hi, emu, log
        s.uc = emu.uc
        s.ins = insns(img, lo, hi)
        s.byaddr = {i.address: i for i in s.ins}
        s.blocks = build_blocks(s.ins, lo, hi)
        s.preds = {a: [] for a in s.blocks}
        for a, bl in s.blocks.items():
            last = bl[-1]
            if last.id in (ARM64_INS_B, ARM64_INS_CBZ, ARM64_INS_CBNZ, ARM64_INS_TBZ, ARM64_INS_TBNZ) and last.operands[-1].type == ARM64_OP_IMM:
                t = tgt(last)
                if t in s.preds: s.preds[t].append(a)
            if not is_b(last) and last.id not in (ARM64_INS_RET, ARM64_INS_BR):
                nx = last.address + 4
                if nx in s.preds: s.preds[nx].append(a)
        # registers only ever written with one mov/movk constant -> keep their snapshot value
        cur = {}; vals = {}; bad = set()
        epi = set()
        for a, bl in s.blocks.items():
            if bl[-1].id == ARM64_INS_RET: epi |= set(i.address for i in bl)
        for i in s.ins:
            if i.address in epi: continue
            try: _, ww = i.regs_access()
            except Exception: continue
            for r in ww:
                k = regidx(r)
                if k is None: continue
                if i.id in (ARM64_INS_MOV, ARM64_INS_MOVZ) and len(i.operands) == 2 and i.operands[1].type == ARM64_OP_IMM:
                    if k in cur: vals.setdefault(k, set()).add(cur[k])
                    cur[k] = i.operands[1].imm & 0xffffffff
                elif i.id == ARM64_INS_MOVK and k in cur:
                    sh = i.operands[1].shift.value if i.operands[1].shift.type else 0
                    cur[k] = (cur[k] & ~(0xffff << sh) | ((i.operands[1].imm & 0xffff) << sh)) & 0xffffffff
                else: bad.add(k)
        for k, v in cur.items(): vals.setdefault(k, set()).add(v)
        s.constregs = {k: next(iter(v)) for k, v in vals.items() if k not in bad and len(v) == 1}
        s.blk_of = {}
        s.no_const = set()
        s.force = {}; s.allowed = None
        for a, bl in s.blocks.items():
            for i in bl: s.blk_of[i.address] = a

    # ---------------- generic emulation ----------------
    def run(s, start, until, seed, setregs=None, keep=(), stop_at=(), maxn=3000, ctx=None):
        """emulate from start until pc in `until` (set). Returns (pc, reason)."""
        uc = s.uc; emu = s.emu
        r = random.Random(seed * 7919 + 13)
        mode = MODES[seed % len(MODES)]
        emu.reset_mem(mode, random.Random(seed))
        def gv(bits): return {'rand': r.getrandbits(bits), 'zero': 0, 'ones': (1 << bits) - 1, 'one': 1}[mode]
        if ctx is not None: uc.context_restore(ctx)
        for k in range(31):
            if k in keep: continue
            if k in s.constregs and k not in s.no_const: uc.reg_write(XR[k], s.constregs[k]); continue
            uc.reg_write(XR[k], gv(64))
        uc.reg_write(UC_ARM64_REG_NZCV, gv(4) << 28)
        uc.reg_write(UC_ARM64_REG_SP, emu.STACK - 0x8000 - (gv(8) & 0xf0 if mode == 'rand' else 0))
        if setregs:
            for k, v in setregs.items(): uc.reg_write(XR[k], v)
        until = set(until); stop_at = set(stop_at)
        st = {'reason': 'count', 'n': 0}
        def hk(uc, a, sz, ud):
            st['n'] += 1
            if a in until or (a in stop_at and st['n'] > 1):
                st['reason'] = 'until' if a in until else 'stop'; uc.emu_stop(); return
            i = s.byaddr.get(a)
            if i is None:
                st['reason'] = 'outside'; uc.emu_stop(); return
            if s.allowed is not None and a not in s.allowed:
                st['reason'] = 'offpath'; uc.emu_stop(); return
            if a in s.force:
                uc.reg_write(UC_ARM64_REG_PC, s.force[a]); return
            if i.id in (ARM64_INS_BL, ARM64_INS_BLR, ARM64_INS_SVC):
                uc.reg_write(UC_ARM64_REG_X0, gv(64)); uc.reg_write(UC_ARM64_REG_PC, a + 4)
            elif i.id in (ARM64_INS_RET, ARM64_INS_BR):
                st['reason'] = 'ret'; uc.emu_stop()
            elif st['n'] > maxn:
                uc.emu_stop()
        emu.cb = hk
        try: uc.emu_start(start, 1 << 60, count=maxn + 10)
        except UcError as e: st['reason'] = 'crash:%s' % e
        emu.cb = None
        return uc.reg_read(UC_ARM64_REG_PC), st['reason']

class Disp:
    """one dispatcher (head H, state register) inside a function."""
    def __init__(s, fn, H):
        s.fn = fn; s.H = H
        bl = fn.blocks[H]
        h0 = bl[0]
        s.SREG = h0.operands[1].reg; s.SCOPY = h0.operands[0].reg
        s.sidx = regidx(s.SREG)
        s.cache = {}
        s.pure_cache = {}
    def is_pure(s, a):
        if a in s.pure_cache: return s.pure_cache[a]
        bl = s.fn.blocks[a]; ok = True
        for i in bl:
            if i.id in (ARM64_INS_CMP, ARM64_INS_CCMP) or i.id == ARM64_INS_B: continue
            if i.id in (ARM64_INS_MOV, ARM64_INS_MOVK, ARM64_INS_MOVZ, ARM64_INS_MOVN) and i.operands[0].type == ARM64_OP_REG:
                if i.operands[0].reg in (s.SREG, s.SCOPY) or md.reg_name(i.operands[0].reg) in ('w8', 'w9', 'w10', 'w11', 'w12', 'w13'):
                    continue
            ok = False; break
        s.pure_cache[a] = ok
        return ok
    def dispatcher_blocks(s):
        """blocks reachable from H through pure blocks."""
        seen = set(); todo = [s.H]
        while todo:
            a = todo.pop()
            if a in seen or a not in s.fn.blocks or not s.is_pure(a): continue
            seen.add(a)
            last = s.fn.blocks[a][-1]
            if last.id == ARM64_INS_B and last.operands[-1].type == ARM64_OP_IMM: todo.append(tgt(last))
            if not is_b(last): todo.append(last.address + 4)
        return seen
    def resolve1(s, st, ctx):
        uc = s.fn.uc
        uc.context_restore(ctx)
        key = (st,) + tuple(uc.reg_read(XR[k]) & 0xffffffff for k in range(0, 29) if k != s.sidx)
        if key in s.cache: return s.cache[key]
        uc.reg_write(XR[s.sidx], st)
        pc = s.H; steps = 0; res = None; seenH = set()
        while steps < 600:
            if pc == s.H:
                v = uc.reg_read(XR[s.sidx]) & 0xffffffff
                if v in seenH: break     # back at head with same value: value not handled
                seenH.add(v)             # (different value: pure state-rewrite node, keep going)
            bl = s.fn.blocks.get(pc)
            if bl is None: break
            if not s.is_pure(pc): res = pc; break
            try: uc.emu_start(pc, 1 << 60, count=len(bl))
            except UcError: break
            pc = uc.reg_read(UC_ARM64_REG_PC); steps += 1
        s.cache[key] = res; return res
    def resolve(s, st, ctx):
        # registers at H are the prologue constants on every entry (compiler invariant),
        # so the snapshot context is authoritative; end-of-block ctx is only a cross-check.
        b = s.resolve1(st, s.snap)
        a = s.resolve1(st, ctx) if ctx is not None else None
        if a and b and a != b:
            s.fn.log('    !! resolve disagreement st=%#x ctx->%#x snap->%#x' % (st, a, b)); return None
        return b

def find_heads(fn):
    cnt = {}
    for i in fn.ins:
        if (is_b(i) or is_cbr(i)) and fn.lo <= tgt(i) < fn.hi: cnt[tgt(i)] = cnt.get(tgt(i), 0) + 1
    heads = []
    for H, c in sorted(cnt.items(), key=lambda x: -x[1]):
        if c < 3: break
        bl = fn.blocks.get(H)
        if not bl: continue
        h0 = bl[0]
        if h0.mnemonic != 'mov' or len(h0.operands) != 2 or h0.operands[1].type != ARM64_OP_REG: continue
        if not md.reg_name(h0.operands[0].reg).startswith('w'): continue
        if len(bl) < 2 or bl[1].id != ARM64_INS_CMP: continue
        heads.append(H)
    return heads

class Unfl:
    def __init__(s, img, caves, log):
        s.img = img; s.caves = caves; s.log = log
        s.patches = []
        s.claimed = set()
        s.starts = []; s.ctxinfo = {}
    def cave(s, n=1):
        """take n consecutive 16-byte caves (lowest address first)."""
        if len(s.caves) < n: return None
        c = s.caves[-n:]; del s.caves[-n:]
        c = sorted(c)
        assert c[-1] - c[0] == 16 * (n - 1)
        return c[0]

    def func(s, lo, hi, emu, prologue=None):
        log = s.log
        fn = Fn(s.img, lo, hi, emu, log)
        heads = find_heads(fn)
        if not heads: log('  no dispatcher'); return None
        stats = []
        for H in heads[:3]:
            d = Disp(fn, H)
            r = s.one_disp(fn, d, prologue or lo)
            if r: stats.append(r)
        return stats

    def snapshot(s, fn, d, entry):
        uc = fn.uc
        # prologue context: deterministic zero-ish env except calls -> 0
        snaps = []
        for seed in (1, 3, 0, 5, 2):
            pc, why = fn.run(entry, {d.H}, seed, maxn=6000)
            if pc == d.H: snaps.append(uc.context_save())
            if len(snaps) == 2: break
        if not snaps: return None
        # registers that differ between two snapshots are environment-dependent
        uc.context_restore(snaps[1]); v1 = [uc.reg_read(XR[k]) for k in range(31)]
        uc.context_restore(snaps[0]); v0 = [uc.reg_read(XR[k]) for k in range(31)]
        d.envdep = set(k for k in range(31) if len(snaps) < 2 or v0[k] != v1[k])
        return snaps[0]

    def one_disp(s, fn, d, entry):
        log = s.log; uc = fn.uc; H = d.H
        fn.no_const = {d.sidx, regidx(d.SCOPY)}
        snap = s.snapshot(fn, d, entry)
        if snap is None:
            log('  head %#x: could not reach from entry %#x' % (H, entry)); return None
        d.snap = snap
        dblocks = d.dispatcher_blocks()
        d.scratch = set()
        for b in dblocks:
            for i in fn.blocks[b]:
                for r in i.regs_access()[1]:
                    k = regidx(r)
                    if k is not None and k != d.sidx: d.scratch.add(k)
        # registers the dispatcher compares against: equal to their snapshot value at every
        # head entry (compiler invariant) -> seeded from the snapshot in all runs
        d.dregs = set()
        for b in dblocks:
            for i in fn.blocks[b]:
                for r in i.regs_access()[0]:
                    k = regidx(r)
                    if k is not None and k not in d.scratch and k != d.sidx and k not in d.envdep: d.dregs.add(k)
        uc.context_restore(snap)
        s.ctxinfo['%x' % fn.lo] = {'H': H, 'sidx': d.sidx, 'regs': [uc.reg_read(XR[k]) for k in range(31)],
                                   'sp': uc.reg_read(UC_ARM64_REG_SP), 'dregs': sorted(d.dregs), 'dblocks': sorted(dblocks)}
        log('  dispatcher blocks=%d scratch=%s dregs=%s' % (len(dblocks), sorted(d.scratch), sorted(d.dregs)))
        # every leaf constant (for state enumeration): states resolved from snapshot
        sites = []
        for a, bl in fn.blocks.items():
            if a in dblocks: continue
            last = bl[-1]
            if is_b(last) and tgt(last) == H: sites.append(('b', a))
            elif is_cbr(last) and tgt(last) == H: sites.append(('cbr', a))
            elif not is_b(last) and last.id not in (ARM64_INS_RET, ARM64_INS_BR) and last.address + 4 == H: sites.append(('fall', a))
        # case map: state value -> case block, collected while resolving
        s.case_of = {}
        done = 0; unres = []
        tally = {}
        for kind, a in sites:
            ok, why = s.site(fn, d, kind, a, dblocks)
            if ok:
                done += 1
                k = kind + ':' + why.split('(')[0].strip()
                tally[k] = tally.get(k, 0) + 1
            else: unres.append((a, why))
        log('  resolved kinds: %s' % ', '.join('%s=%d' % kv for kv in sorted(tally.items())))
        for a, why in unres:
            log('    unresolved %s blk %#x: %s' % ({k: kk for kk, k in sites}.get(a), a, why))
        log('  head=%#x state=%s sites=%d patched=%d unresolved=%d' % (H, md.reg_name(d.SREG), len(sites), done, len(unres)))
        return (H, len(sites), done, len(unres), [w for _, w in unres])

    # --- evaluate state at a point over envs; returns list of (val or None, ctx)
    def states_at(s, fn, d, start, stop, setregs=None, keep=()):
        res = []
        for seed in SEEDS:
            pc, why = fn.run(start, {stop}, seed, setregs=setregs, keep=set(keep) | d.dregs, stop_at={d.H}, ctx=d.snap)
            if pc != stop: res.append((None, why, None)); continue
            res.append((fn.uc.reg_read(XR[d.sidx]) & 0xffffffff, why, fn.uc.context_save()))
        return res

    @staticmethod
    def writes(i, k):
        try: ww = i.regs_access()[1]
        except Exception: return True
        return any(regidx(r) == k for r in ww)

    def state_def(s, fn, d, path):
        """walk path backwards: (def_insn, index) of the last write of the state register,
        following one level of `mov wS, wX` register copies. None if no def on path."""
        k = d.sidx
        for n in range(len(path) - 1, -1, -1):
            i = path[n]
            if s.writes(i, k):
                if i.id == ARM64_INS_MOV and len(i.operands) == 2 and i.operands[1].type == ARM64_OP_REG and regidx(i.operands[1].reg) is not None:
                    k2 = regidx(i.operands[1].reg)
                    for m in range(n - 1, -1, -1):
                        j = path[m]
                        if s.writes(j, k2):
                            if j.id in CSELS:
                                # j is the last write of k2 before the copy, so k2 is unchanged up to the mov;
                                # writes of the state reg before the mov are dead (overwritten by it)
                                return j, m
                            return i, n
                return i, n
        return None, None

    def classify(s, fn, d, start, stop, path, setregs=None):
        """-> ('const', v, ctx) | ('cond', cc, va, vb, ctx) | ('none', why)"""
        rs = s.states_at(fn, d, start, stop, setregs=setregs)
        vals = set(v for v, _, _ in rs)
        nn = vals - {None}
        sd, n = s.state_def(fn, d, path)
        if sd is not None and sd.id in CSELS:
            after = path[n + 1:]
            if any(i.id in FLAGW or i.id in (ARM64_INS_BL, ARM64_INS_BLR, ARM64_INS_SVC) for i in after):
                return ('none', 'flags clobbered after %s' % sd.mnemonic)
            cc = sd.op_str.split(',')[-1].strip()
            if sd.id in (ARM64_INS_CSET, ARM64_INS_CSETM, ARM64_INS_CINC): return ('none', 'cset-like %s' % sd.mnemonic)
            dst = regidx(sd.operands[0].reg)
            outs = set(); whys = set()
            for seed in SEEDS:
                pc, why = fn.run(start, {sd.address}, seed, setregs=setregs, keep=d.dregs, stop_at={d.H}, ctx=d.snap)
                if pc != sd.address: outs = None; whys.add(why); break
                va = rval(fn.uc, sd.operands[1].reg)
                vb = rval(fn.uc, sd.operands[2].reg)
                if sd.id == ARM64_INS_CSINC: vb = (vb + 1) & 0xffffffff
                elif sd.id == ARM64_INS_CSINV: vb = (~vb) & 0xffffffff
                elif sd.id == ARM64_INS_CSNEG: vb = (-vb) & 0xffffffff
                outs.add((va, vb))
            if outs is None: return ('none', 'csel unreachable: %s' % whys)
            if len(outs) != 1: return ('none', 'csel operands vary (%d)' % len(outs))
            va, vb = outs.pop()
            # the final value must match one of the operands in every env
            if not nn or None in vals or not nn <= {va, vb}: return ('none', 'csel inconsistent vals=%s' % vals)
            return ('cond', cc, va, vb, rs[0][2])
        if None in vals:
            return ('none', 'run failed: %s' % set(w for v, w, _ in rs if v is None))
        if len(nn) == 1:
            # the state must be *syntactically* constant on the path: its defining instruction is a
            # mov/movk immediate, or a copy of a dispatcher-constant register. A value that merely did
            # not vary over the test environments (data-dependent) is never accepted (equal values across environments are not proof of a constant).
            if sd is None: return ('none', 'const without def on path')
            if sd.id in (ARM64_INS_MOVK,):
                pass
            elif sd.id in (ARM64_INS_MOV, ARM64_INS_MOVZ, ARM64_INS_MOVN, ARM64_INS_ORR) and len(sd.operands) >= 2:
                src = sd.operands[1]
                if src.type == ARM64_OP_REG:
                    k2 = regidx(src.reg)
                    if not (k2 in d.dregs or k2 in fn.constregs) or sd.id != ARM64_INS_MOV:
                        return ('none', 'state copied from non-constant reg (%s)' % sd.op_str)
                elif src.type != ARM64_OP_IMM:
                    return ('none', 'nonsyntactic const (%s %s)' % (sd.mnemonic, sd.op_str))
            else:
                return ('none', 'nonsyntactic const (%s %s)' % (sd.mnemonic, sd.op_str))
            return ('const', nn.pop(), rs[0][2])
        return ('none', 'varies(%d)%s' % (len(nn), ' def=%s' % sd.mnemonic if sd is not None else ' (no def in block)'))

    def target_ok(s, fn, d, t):
        """case block must not read dispatcher scratch regs (w9..w13 / SCOPY) before writing them."""
        bl = fn.blocks.get(t)
        if bl is None: return False
        scratch = d.scratch
        written = set()
        for i in bl:
            try: rr, ww = i.regs_access()
            except Exception: return False
            for r in rr:
                k = regidx(r)
                if k in scratch and k not in written: return False
            for r in ww:
                k = regidx(r)
                if k is not None: written.add(k)
        return True

    def tgt_of(s, fn, d, v, ctx, why):
        t = d.resolve(v, ctx)
        if t is None: why.append('state %#x unresolved' % v); return None
        if not s.target_ok(fn, d, t): why.append('case %#x reads dispatcher scratch' % t); return None
        s.case_of[v] = t
        return t

    def site(s, fn, d, kind, a, dblocks):
        bl = fn.blocks[a]; last = bl[-1]
        stop = last.address if kind != 'fall' else last.address + 4
        why = []
        c = s.classify(fn, d, a, stop if kind != 'fall' else d.H, [i for i in bl if kind == 'fall' or i.address < stop])
        if kind == 'fall':
            # emulate up to head (stop = H, stop_at H is the until target itself)
            pass
        if c[0] == 'none' and (('varies' in c[1] and 'no def' in c[1]) or 'operands vary' in c[1]):
            # state comes from predecessors
            return s.phi_site(fn, d, kind, a, dblocks, c[1])
        if c[0] == 'none': return False, c[1]
        return s.emit(fn, d, kind, a, c, why)

    def emit(s, fn, d, kind, a, c, why, at=None):
        """patch the end of block a according to classification c. `at` overrides patch location."""
        bl = fn.blocks[a]; last = bl[-1]
        if last.address in s.claimed: return False, 'site insn already patched'
        r = s.emit2(fn, d, kind, a, c, why)
        if r[0]:
            s.claimed.add(last.address); s.starts.append((fn.lo, a, last.address))
        return r

    def emit2(s, fn, d, kind, a, c, why):
        bl = fn.blocks[a]; last = bl[-1]
        if c[0] == 'const':
            t = s.tgt_of(fn, d, c[1], c[2], why)
            if not t: return False, ';'.join(why)
            if kind == 'b':
                s.patches.append((last.address, enc_b(last.address, t)))
            elif kind == 'fall':
                # last insn falls into H: put "last; b t" in a cave
                if s.pcrel(last): return False, 'fall: pc-relative last insn'
                cv = s.cave()
                if cv is None: return False, 'no caves'
                s.patches.append((cv, last.bytes + enc_b(cv + 4, t)))
                s.patches.append((last.address, enc_b(last.address, cv)))
            elif kind == 'cbr':
                cv = s.cave()
                if cv is None: return False, 'no caves'
                s.patches.append((cv, s.reloc_cbr(last, cv, t) + enc_b(cv + 4, last.address + 4)))
                s.patches.append((last.address, enc_b(last.address, cv)))
            return True, 'const'
        _, cc, va, vb, ctx = c
        ta = s.tgt_of(fn, d, va, ctx, why); tb = s.tgt_of(fn, d, vb, ctx, why)
        if not (ta and tb): return False, ';'.join(why)
        if kind == 'b':
            cv = s.cave()
            if cv is None: return False, 'no caves'
            s.patches.append((cv, enc_bc(cv, cv + 8, cc) + enc_b(cv + 4, tb) + enc_b(cv + 8, ta)))
            s.patches.append((last.address, enc_b(last.address, cv)))
        elif kind == 'fall':
            if s.pcrel(last) or last.id in FLAGW and last.id != ARM64_INS_CSEL: return False, 'fall: bad last'
            cv = s.cave()
            if cv is None: return False, 'no caves'
            s.patches.append((cv, last.bytes + enc_bc(cv + 4, cv + 12, cc) + enc_b(cv + 8, tb) + enc_b(cv + 12, ta)))
            s.patches.append((last.address, enc_b(last.address, cv)))
        else:
            return False, 'conditional state on conditional-branch site'
        return True, 'cond'

    def pcrel(s, i):
        return i.id in (ARM64_INS_ADR, ARM64_INS_ADRP, ARM64_INS_B, ARM64_INS_BL, ARM64_INS_CBZ, ARM64_INS_CBNZ, ARM64_INS_TBZ, ARM64_INS_TBNZ) or \
            (i.id in (ARM64_INS_LDR, ARM64_INS_LDRSW, ARM64_INS_PRFM) and any(o.type == ARM64_OP_IMM for o in i.operands[1:]))

    def reloc_cbr(s, i, pc, t):
        """re-encode conditional branch i at pc with new target t."""
        w = struct.unpack('<I', i.bytes)[0]
        d = (t - pc) >> 2
        if is_bcond(i):
            assert -(1 << 18) <= d < (1 << 18)
            return struct.pack('<I', (w & 0xff00001f) | ((d & 0x7ffff) << 5))
        if i.id in (ARM64_INS_CBZ, ARM64_INS_CBNZ):
            assert -(1 << 18) <= d < (1 << 18)
            return struct.pack('<I', (w & 0xff00001f) | ((d & 0x7ffff) << 5))
        assert -(1 << 13) <= d < (1 << 13)
        return struct.pack('<I', (w & 0xfff8001f) | ((d & 0x3fff) << 5))

    def reloc(s, i, pc):
        """relocate a single instruction to pc; None if impossible."""
        w = struct.unpack('<I', i.bytes)[0]
        if i.id == ARM64_INS_ADRP:
            page = i.operands[1].imm
            d = (page - (pc & ~0xfff)) >> 12
            if not -(1 << 20) <= d < (1 << 20): return None
            return struct.pack('<I', (w & 0x9f00001f) | ((d & 3) << 29) | (((d >> 2) & 0x7ffff) << 5))
        if i.id == ARM64_INS_BL: return enc_bl(pc, tgt(i))
        if is_b(i): return enc_b(pc, tgt(i))
        if is_cbr(i): return s.reloc_cbr(i, pc, tgt(i))
        if s.pcrel(i): return None
        return i.bytes

    def edge_kind(s, fn, p, nxt):
        """how block p transfers to block nxt: 'b' | 'cbr_t' (taken) | 'cbr_f' (fallthrough) | 'fall' | None"""
        pl = fn.blocks[p][-1]
        if is_b(pl): return 'b' if tgt(pl) == nxt else None
        if is_cbr(pl):
            if tgt(pl) == nxt and pl.address + 4 == nxt: return None
            if tgt(pl) == nxt: return 'cbr_t'
            if pl.address + 4 == nxt: return 'cbr_f'
            return None
        if pl.id in (ARM64_INS_RET, ARM64_INS_BR): return None
        return 'fall' if pl.address + 4 == nxt else None

    def chain_path(s, fn, chain, stop, kind):
        """instructions executed along chain up to stop (excluding branch insns that just link the chain)."""
        path = []
        for n, b in enumerate(chain):
            bl = fn.blocks[b]
            if n == len(chain) - 1:
                path += [i for i in bl if kind == 'fall' or i.address < stop]
            else:
                path += [i for i in bl if not (i is bl[-1] and (is_b(i) or is_cbr(i)))]
        return path

    def chain_force(s, fn, chain):
        f = {}
        for n in range(len(chain) - 1):
            pl = fn.blocks[chain[n]][-1]
            if is_b(pl) or is_cbr(pl): f[pl.address] = chain[n + 1]
        return f

    def classify_chain(s, fn, d, chain, stop, kind):
        path = s.chain_path(fn, chain, stop, kind)
        fn.force = s.chain_force(fn, chain)
        fn.allowed = set(i.address for b in chain for i in fn.blocks[b])
        try:
            return s.classify(fn, d, chain[0], stop, path)
        finally:
            fn.force = {}; fn.allowed = None

    def phi_site(s, fn, d, kind, a, dblocks, why0):
        """state (or csel operand) not defined in block a: enumerate backward chains of predecessors
        (depth <= 3) until each chain fixes the state; then patch at the site if all chains agree,
        otherwise clone the chain tail per incoming edge."""
        bl = fn.blocks[a]; last = bl[-1]
        stop = last.address if kind != 'fall' else d.H
        if kind == 'cbr': return False, why0 + '; phi on cbr site'
        done = []; todo = [[a]]
        while todo:
            c = todo.pop()
            head = c[0]
            preds = fn.preds.get(head, [])
            if not preds: return False, why0 + '; chain head %#x has no preds' % head
            for p in preds:
                if p in dblocks: return False, why0 + '; %#x reached from dispatcher' % head
                if p in c: return False, why0 + '; loop via %#x' % p
                if s.edge_kind(fn, p, head) is None: return False, why0 + '; odd edge %#x->%#x' % (p, head)
                nc = [p] + c
                r = s.classify_chain(fn, d, nc, stop, kind)
                if r[0] != 'none': done.append((nc, r)); continue
                if len(nc) >= 4 or not ('varies' in r[1] or 'operands vary' in r[1]):
                    return False, why0 + '; chain %s: %s' % ('>'.join('%x' % x for x in nc), r[1])
                todo.append(nc)
            if len(done) > 24: return False, why0 + '; too many chains'
        why = []
        keys = set((r[0],) + tuple(r[1:-1]) for _, r in done)
        # site block must not be entered other than through the enumerated chains: it must not be a case
        if any(t == a for t in s.case_of.values()): return False, 'phi block is also a case'
        if len(keys) == 1:
            r = done[0][1]
            ok, w = s.emit(fn, d, kind, a, r, why)
            return ok, ('phi-same(%d) ' % len(done)) + w
        edges = [(c[0], c[1]) for c, _ in done]
        if len(set(edges)) != len(edges): return False, 'phi: ambiguous chain edges'
        if sum(len(fn.blocks[b]) for c, _ in done for b in c[1:]) > 400: return False, 'phi: clone too big'
        out = []; claims = []
        for c, r in done:
            p, b1 = c[0], c[1]
            ek = s.edge_kind(fn, p, b1)
            pl = fn.blocks[p][-1]
            body = []
            for n, b in enumerate(c[1:]):
                bb = fn.blocks[b]
                if b == a:
                    body += [('i', i) for i in (bb if kind == 'fall' else bb[:-1])]
                else:
                    il = bb[-1]
                    nxt = c[1 + n + 1]
                    body += [('i', i) for i in bb[:-1]]
                    e = s.edge_kind(fn, b, nxt)
                    if e == 'b': pass
                    elif e == 'fall': body.append(('i', il))
                    elif e == 'cbr_f': body.append(('cbr', il, tgt(il)))
                    elif e == 'cbr_t': body.append(('cbrinv', il, il.address + 4))
                    else: return False, 'phi: odd inner edge'
            nins = len(body) + (1 if r[0] == 'const' else 3) + (2 if ek in ('fall', 'cbr_f') else 0)
            cv = s.cave((nins * 4 + 15) // 16)
            if cv is None: return False, 'no caves'
            pc = cv; code = b''
            if ek == 'fall':
                rr = s.reloc(pl, pc)
                if rr is None: return False, 'phi: pc-rel fall insn'
                code += rr; pc += 4
                code += enc_b(pc, pc + 4); pc += 4   # (keeps layout simple)
                entry = cv
            elif ek == 'cbr_f':
                code += s.reloc_cbr(pl, pc, tgt(pl)); pc += 4
                code += enc_b(pc, pc + 4); pc += 4
                entry = cv
            body_at = pc
            for it in body:
                if it[0] == 'i':
                    rr = s.reloc(it[1], pc)
                    if rr is None: return False, 'phi clone: unrelocatable %s' % it[1].mnemonic
                elif it[0] == 'cbr':
                    rr = s.reloc_cbr(it[1], pc, it[2])
                else:
                    rr = s.inv_cbr(it[1], pc, it[2])
                    if rr is None: return False, 'phi clone: cannot invert'
                code += rr; pc += 4
            if r[0] == 'const':
                t = s.tgt_of(fn, d, r[1], r[2], why)
                if not t: return False, ';'.join(why)
                code += enc_b(pc, t)
            else:
                _, cc, va, vb, ctx = r
                ta = s.tgt_of(fn, d, va, ctx, why); tb = s.tgt_of(fn, d, vb, ctx, why)
                if not (ta and tb): return False, ';'.join(why)
                code += enc_bc(pc, pc + 8, cc) + enc_b(pc + 4, tb) + enc_b(pc + 8, ta)
            out.append((cv, code))
            if ek == 'b': out.append((pl.address, enc_b(pl.address, body_at)))
            elif ek == 'cbr_t': out.append((pl.address, s.reloc_cbr(pl, pl.address, body_at)))
            else: out.append((pl.address, enc_b(pl.address, cv)))
            claims.append(pl.address)
        if any(x in s.claimed for x in claims): return False, 'phi: edge insn already patched'
        s.claimed |= set(claims)
        for c, _ in done: s.starts.append((fn.lo, c[0], last.address))
        s.patches.extend(out)
        return True, 'phi-clone(%d)' % len(done)

    def inv_cbr(s, i, pc, t):
        w = struct.unpack('<I', i.bytes)[0]
        if is_bcond(i): w ^= 1          # cond code lsb flips the condition (not for al/nv)
        elif i.id in (ARM64_INS_CBZ, ARM64_INS_CBNZ, ARM64_INS_TBZ, ARM64_INS_TBNZ): w ^= 1 << 24
        else: return None
        j = next(md.disasm(struct.pack('<I', w), i.address))
        return s.reloc_cbr(j, pc, t)


def main():
    src, out, logf = sys.argv[1], sys.argv[2], sys.argv[3]
    args = sys.argv[4:]
    rngs = []
    for x in args:
        p = x.split(':')
        rngs.append((int(p[0], 16), int(p[1], 16), int(p[2], 16) if len(p) > 2 else None))
    L = open(logf, 'w')
    def log(m): print(m); L.write(m + '\n'); L.flush()
    img = Img(src)
    eh = [x for x in img.elf.sections if x.name == '.eh_frame'][0]
    # caves are taken from the END of .eh_frame (tools/ida_batch_dec.py turns the last
    # 16*CAVES+16 bytes into code); list is ascending, Unfl.cave() pops the highest ones.
    end = (eh.virtual_address + eh.size) & ~3
    caves = sorted(end - 16 * (k + 2) for k in range((eh.size - 64) // 16))
    ncav0 = len(caves)
    u = Unfl(img, caves, log)
    emu = Emu(img)
    summary = []; sitesf = []
    for lo, hi, ent in rngs:
        log('func %#x-%#x' % (lo, hi))
        c0 = set(u.claimed)
        st = u.func(lo, hi, emu, ent)
        sitesf.extend('%x %x\n' % (lo, x) for x in sorted(u.claimed - c0))
        summary.append((lo, st))
    seen = {}
    for a, b in u.patches:
        for k in range(len(b)):
            if a + k in seen and seen[a + k] != b[k]: raise SystemExit('patch overlap at %#x' % (a + k))
            seen[a + k] = b[k]
        o = img.off(a); img.data[o:o + len(b)] = b
    open(out, 'wb').write(img.data)
    used = ncav0 - len(caves)
    log('patches %d caves used %d' % (len(u.patches), used))
    log('SUMMARY')
    for lo, st in summary:
        if not st: log('%#x skipped' % lo); continue
        for H, n, dn, un, _ in st: log('%#x head %#x sites %d resolved %d unresolved %d' % (lo, H, n, dn, un))
    open(out + '.caves', 'w').write(str(used))
    open(out + '.sites', 'w').write(''.join(sitesf))
    import json
    json.dump({'ctx': u.ctxinfo, 'starts': u.starts}, open(out + '.ctx.json', 'w'))

if __name__ == '__main__':
    main()

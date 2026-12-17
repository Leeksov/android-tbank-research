#!/usr/bin/env python3
"""Dump MIAF (libi.so) encrypted string table: id -> plaintext.
Runs .init_array ctors in Unicorn, then locates the std::unordered_map<u64,{u8 key; vector<u8>}>."""
import sys, struct, json, lief
from unicorn import *
from unicorn.arm64_const import *

path = sys.argv[1]
elf = lief.parse(path)
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
uc.ctl_exits_enabled(True) if hasattr(uc,'ctl_exits_enabled') else None
PG = 0x1000
hi = 0
for seg in elf.segments:
    if seg.type == lief.ELF.Segment.TYPE.LOAD:
        s = seg.virtual_address & ~(PG-1); e = (seg.virtual_address + seg.virtual_size + PG-1) & ~(PG-1)
        hi = max(hi, e)
uc.mem_map(0, hi + 0x10000)
for seg in elf.segments:
    if seg.type == lief.ELF.Segment.TYPE.LOAD:
        uc.mem_write(seg.virtual_address, bytes(seg.content))
# stubs region
STUB = 0x10000000; uc.mem_map(STUB, 0x100000)
HEAP = 0x20000000; HEAPSZ = 0x4000000; uc.mem_map(HEAP, HEAPSZ)
STACK = 0x30000000; uc.mem_map(STACK, 0x200000)
TLS = 0x31000000; uc.mem_map(TLS, 0x10000)
uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS + 0x100)
heap_ptr = [HEAP + 0x10]
stubs = {}; names = []
def stub_for(name):
    if name not in stubs:
        a = STUB + len(names) * 8; names.append(name); stubs[name] = a
        uc.mem_write(a, b'\xc0\x03\x5f\xd6')  # ret
    return stubs[name]
for r in elf.relocations:
    t = r.type
    tn = str(t).split('.')[-1]
    if tn == 'AARCH64_RELATIVE':
        uc.mem_write(r.address, struct.pack('<Q', r.addend))
    elif tn in ('AARCH64_JUMP_SLOT', 'AARCH64_GLOB_DAT', 'AARCH64_ABS64'):
        sym = r.symbol
        if sym is not None and sym.value != 0 and sym.shndx != 0:
            uc.mem_write(r.address, struct.pack('<Q', sym.value + r.addend))
        else:
            uc.mem_write(r.address, struct.pack('<Q', stub_for(sym.name if sym else '?') + (r.addend if tn=='AARCH64_ABS64' else 0)))
def alloc(n):
    a = (heap_ptr[0] + 15) & ~15; heap_ptr[0] = a + max(n, 1); return a
def R(r): return uc.reg_read(r)
def hook_code(uc, addr, size, ud):
    if not (STUB <= addr < STUB + 8*len(names)): return
    nm = names[(addr - STUB)//8]; x0,x1,x2 = R(UC_ARM64_REG_X0),R(UC_ARM64_REG_X1),R(UC_ARM64_REG_X2)
    ret = 0
    if nm in ('malloc','_Znwm','_Znam'): ret = alloc(x0)
    elif nm == 'calloc': ret = alloc(x0*x1)
    elif nm == 'realloc':
        ret = alloc(x1)
        if x0: uc.mem_write(ret, bytes(uc.mem_read(x0, x1)))
    elif nm == 'posix_memalign':
        p = alloc(x2 + x1); p = (p + x1 - 1) & ~(x1-1); uc.mem_write(x0, struct.pack('<Q', p))
    elif nm in ('memcpy','memmove','__memcpy_chk'):
        if x2: uc.mem_write(x0, bytes(uc.mem_read(x1, x2)))
        ret = x0
    elif nm in ('memset','__memset_chk'):
        if x2: uc.mem_write(x0, bytes([x1 & 0xff]) * x2)
        ret = x0
    elif nm in ('strlen','__strlen_chk'):
        n = 0
        while uc.mem_read(x0+n,1)[0]: n += 1
        ret = n
    elif nm == 'memcmp':
        a,b = bytes(uc.mem_read(x0,x2)), bytes(uc.mem_read(x1,x2)); ret = (a>b)-(a<b)
    elif nm in ('pthread_once',):
        # call init routine x1 later is complex; just mark done
        ret = 0
    elif nm in ('pthread_key_create',):
        uc.mem_write(x0, b'\x01\0\0\0'); ret = 0
    elif nm in ('abort','__stack_chk_fail','_exit','exit'):
        print('!! hit', nm, file=sys.stderr); uc.emu_stop(); return
    unk.add(nm)
    uc.reg_write(UC_ARM64_REG_X0, ret & 0xffffffffffffffff)
unk = set()
uc.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB+0x100000)
RET = STUB + 0xff000; uc.mem_write(RET, b'\x00\x00\x00\x00')
def call(fn):
    uc.reg_write(UC_ARM64_REG_SP, STACK + 0x1f0000); uc.reg_write(UC_ARM64_REG_LR, RET)
    for r in range(UC_ARM64_REG_X0, UC_ARM64_REG_X0+8): uc.reg_write(r, 0)
    try: uc.emu_start(fn, RET, count=200_000_000)
    except UcError as e: print('ctor %x: %s pc=%x' % (fn, e, R(UC_ARM64_REG_PC)), file=sys.stderr)
ia = [s for s in elf.sections if s.name == '.init_array'][0]
ctors = [struct.unpack('<Q', bytes(uc.mem_read(ia.virtual_address + i, 8)))[0] for i in range(0, ia.size, 8)]
for c in ctors: call(c)
# locate unordered_map: [buckets(heap), bcount, first(heap), size, float 1.0]
bss = [s for s in elf.sections if s.name in ('.bss', '.data')]
def q(a): return struct.unpack('<Q', bytes(uc.mem_read(a, 8)))[0]
def inheap(a): return HEAP <= a < heap_ptr[0]
best = None
for s in bss:
    for a in range(s.virtual_address & ~7, s.virtual_address + s.size - 40, 8):
        b, n, first, size = q(a), q(a+8), q(a+16), q(a+24)
        if inheap(b) and 0 < n < 100000 and inheap(first) and 10 < size < 100000 and bytes(uc.mem_read(a+32,4)) == b'\x00\x00\x80\x3f':
            if q(first+8) == q(first+16) and (best is None or size > best[1]): best = (a, size)
addr, size = best
out = {}
node = q(addr+16)
while node:
    key = q(node+16); x = uc.mem_read(node+24,1)[0]; b, e = q(node+32), q(node+40)
    data = bytes(uc.mem_read(b, e-b)) if e > b else b''
    out[str(struct.unpack('<q', struct.pack('<Q', key))[0])] = bytes(c ^ x for c in data).decode('utf-8', 'backslashreplace')
    node = q(node)
print('map @%#x entries=%d decoded=%d stubs=%s' % (addr, size, len(out), sorted(unk)), file=sys.stderr)
json.dump(out, sys.stdout, ensure_ascii=False, indent=0, sort_keys=True)

import sys, lief, struct
from capstone import *
from capstone.arm64 import *
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM); md.detail=True
def load(f):
    e=lief.parse(f); d=open(f,'rb').read()
    def ins(a):
        o=e.virtual_address_to_offset(a); return next(md.disasm(d[o:o+4],a),None)
    return ins
F=[l.split(':') for l in sys.argv[3:]]
io=load(sys.argv[1]); ip=load(sys.argv[2])
def reach(ins, lo, hi):
    seen=set(); todo=[lo]
    while todo:
        a=todo.pop()
        if a in seen: continue
        if not (lo<=a<hi) and not (0x71d68<=a<0x71d68+0x1e650): continue
        seen.add(a); i=ins(a)
        if i is None: continue
        if i.id==ARM64_INS_RET or i.id==ARM64_INS_BR: continue
        if i.id in (ARM64_INS_B,ARM64_INS_CBZ,ARM64_INS_CBNZ,ARM64_INS_TBZ,ARM64_INS_TBNZ):
            todo.append(i.operands[-1].imm)
            if i.id==ARM64_INS_B and i.cc in (ARM64_CC_INVALID,ARM64_CC_AL): continue
        todo.append(a+4)
    return seen
for lo,hi in F:
    lo=int(lo,16); hi=int(hi,16)
    ro=reach(io,lo,hi); rp=reach(ip,lo,hi)
    calls=[a for a in range(lo,hi,4) if io(a) and io(a).id in (ARM64_INS_BL,ARM64_INS_BLR,ARM64_INS_SVC)]
    lost=[a for a in calls if a in ro and a not in rp]
    print('%x calls/svc %d reach_orig %d reach_patched %d lost %s'%(lo,len(calls),sum(a in ro for a in calls),sum(a in rp for a in calls),[hex(x) for x in lost][:20]))

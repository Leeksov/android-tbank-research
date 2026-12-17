import sys, lief, collections
from capstone import *
elf=lief.parse(sys.argv[1])
text=[s for s in elf.sections if s.name=='.text'][0]
code=bytes(text.content); base=text.virtual_address
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=False; md.skipdata=True
cnt=collections.Counter(); svc=[]; brs=0; adrp_targets=collections.Counter()
prev=None
for i in md.disasm(code, base):
    m=i.mnemonic; cnt[m]+=1
    if m=='svc': svc.append(i.address)
    if m=='br': brs+=1
    if m=='adrp': prev=(i.op_str.split(',')[0], int(i.op_str.split('#')[-1],16))
    elif m in('ldr','ldrb','ldrsw') and prev and '[%s'%prev[0] in i.op_str and '#' in i.op_str:
        try:
            off=int(i.op_str.split('#')[-1].rstrip(']!'),16); adrp_targets[prev[1]+off]+=1
        except: pass
syms={s.value:s.name for s in elf.symbols if s.value}
bss=[s for s in elf.sections if s.name=='.bss'][0]
print('insns',sum(cnt.values()),'svc',len(svc),'br',brs)
print('top loaded globals in .bss:')
for a,c in adrp_targets.most_common(12):
    if bss.virtual_address<=a<bss.virtual_address+bss.size: print(hex(a),c,syms.get(a,''))
print('svc sites',[hex(a) for a in svc])

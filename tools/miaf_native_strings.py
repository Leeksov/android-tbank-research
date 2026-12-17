#!/usr/bin/env python3
"""MIAF libi.so second string layer: lazily-decrypted structs {u8* enc; u64 len; u8 key; char* cache; pthread_mutex_t mtx} (stride 0x48) in .data."""
import sys, struct, lief, json
elf=lief.parse(sys.argv[1])
mem={}
rel={r.address:r.addend for r in elf.relocations if str(r.type).endswith('RELATIVE')}
def sec(n): return [s for s in elf.sections if s.name==n][0]
def rd(a,n):
    for s in elf.sections:
        if s.virtual_address<=a<s.virtual_address+s.size and s.type!=lief.ELF.Section.TYPE.NOBITS:
            o=a-s.virtual_address; return bytes(s.content[o:o+n])
    return None
def q(a):
    if a in rel: return rel[a]
    b=rd(a,8); return struct.unpack('<Q',b)[0] if b else None
data=sec('.data'); ro=[sec('.rodata')]
out={}
a=data.virtual_address
end=data.virtual_address+data.size-0x20
while a<end:
    p=q(a); n=q(a+8); k=rd(a+16,1); c=q(a+24)
    if p and n and 0<n<4096 and c==0 and rd(p,n) is not None and a in rel:
        enc=rd(p,n); s=bytes(x^k[0] for x in enc)
        if all(32<=ch<127 or ch in (9,10,13) for ch in s.rstrip(b'\0')):
            out['%#x'%a]=s.decode('latin1'); a+=0x48; continue
    a+=8
json.dump(out,sys.stdout,indent=0,ensure_ascii=False)
print('\n#',len(out),file=sys.stderr)

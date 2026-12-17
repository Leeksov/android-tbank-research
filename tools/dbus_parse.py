import struct,glob
def al(o,n): return (o+n-1)//n*n
def parse(m):
    e,t,fl,ver,bl,ser,fal=struct.unpack_from('<cBBBIII',m,0)
    o=16; end=16+fal; f={}
    while o<end:
        o=al(o,8); code=m[o]; sl=m[o+1]; sig=m[o+2:o+2+sl].decode(); o+=3+sl
        if sig in('s','o'):
            o=al(o,4); n=struct.unpack_from('<I',m,o)[0]; v=m[o+4:o+4+n].decode(); o+=5+n
        elif sig=='g':
            n=m[o]; v=m[o+1:o+1+n].decode(); o+=2+n
        elif sig=='u':
            o=al(o,4); v=struct.unpack_from('<I',m,o)[0]; o+=4
        f[{1:'PATH',2:'INTERFACE',3:'MEMBER',6:'DEST',8:'SIGNATURE',5:'REPLY_SERIAL'}.get(code,code)]=v
    bo=al(end,8)
    return dict(type=t,flags=fl,serial=ser,bodylen=bl,fields=f,body=m[bo:bo+bl].hex())
for fn in sorted(glob.glob('blob_*.bin')):
    print(fn, parse(open(fn,'rb').read()))

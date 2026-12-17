import lief,struct,sys
b=lief.parse('../../raw/tbank_app/lib/arm64-v8a/libi.so')
def frames(d):
    i=0
    while i<len(d):
        h0,h1=d[i],d[i+1]; i+=2
        ln=h1&0x7f
        if ln==126: ln=struct.unpack('>H',d[i:i+2])[0]; i+=2
        elif ln==127: ln=struct.unpack('>Q',d[i:i+8])[0]; i+=8
        key=d[i:i+4] if h1&0x80 else b'\0'*4
        if h1&0x80: i+=4
        p=bytes(c^key[j%4] for j,c in enumerate(d[i:i+ln])); i+=ln
        yield h0,h1,key,p
for a,n in [(0x603CA,0x102),(0x604CC,0xA9)]:
    d=bytes(b.get_content_from_virtual_address(a,n))
    print('== blob',hex(a),hex(n))
    for h0,h1,k,p in frames(d):
        print(' FIN=%d op=%d mask=%s len=%d'%(h0>>7,h0&15,k.hex(),len(p)))
        print('  ',p.hex()); print('  ',p)
        open('blob_%x_%d.bin'%(a,len(p)),'wb').write(p)

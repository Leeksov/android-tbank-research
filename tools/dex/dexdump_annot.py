import sys,re,json
S=json.load(open(sys.argv[1])); meth=sys.argv[3]
out=[];on=False;last=None
for l in open(sys.argv[2],errors='replace'):
    if re.match(r"\s+name\s+: '",l): on=(l.split("'")[1]==meth)
    if not on: continue
    m=re.search(r"const-wide v\d+, #(?:long )?(-?\d+)",l)
    if m and m.group(1) in S: last=S[m.group(1)]; out.append('   STR %r'%last); continue
    m=re.search(r"(invoke-\w+(?:/range)?) .*?, (L[^;]+;\.[\w<>$]+):",l)
    if m and 'Executor;.exec:' not in l and 'Intrinsics' not in l: out.append('%s %s'%(m.group(1).split('-')[1],m.group(2)))
    m=re.search(r"(sget|sput|iget|iput)\S* .*?, (L[^;]+;\.\w+):",l)
    if m and 'rs0/g' in l: out.append('  %s %s'%(m.group(1),m.group(2)))
print("\n".join(out))

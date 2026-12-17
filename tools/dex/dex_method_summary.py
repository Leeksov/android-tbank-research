import sys,re,json
S=json.load(open(sys.argv[1])); dump=sys.argv[2]; meths=sys.argv[3].split(',')
cur=None; info={}
for l in open(dump,errors='replace'):
    m=re.match(r"\s+name\s+: '([^']+)'",l)
    if m: cur=m.group(1) if m.group(1) in meths else None; 
    if not cur: continue
    d=info.setdefault(cur,{'str':[],'calls':set(),'shorts':[]})
    m=re.search(r"const-wide v\d+, #\S+ \S+ // #([0-9a-f]+)",l)
    if m:
        v=int(m.group(1),16); v=v-(1<<64) if v>=1<<63 else v
        if str(v) in S: d['str'].append(S[str(v)])
    m=re.search(r'const-string v\d+, "(.*)" //',l)
    if m: d['str'].append(m.group(1))
    m=re.search(r"invoke-\S+ .*?, (L[^;]+;\.[\w<>$]+):",l)
    if m and not re.search(r'kotlin|java/lang/(String|Integer|Short|Boolean|Object)|StringBuilder|Intrinsics|Executor;\.exec:',m.group(1)): d['calls'].add(m.group(1))
    m=re.search(r"ByteBuffer;\.putShort",l)
    if m: d['shorts'].append('putShort')
for k,d in info.items():
    print('=====',k); print(' strings:',sorted(set(d['str']))[:80]); print(' calls:',sorted(d['calls'])[:60])

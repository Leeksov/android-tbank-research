import sys,re,json,os
strings=json.load(open(sys.argv[1])); src=sys.argv[2]; dst=sys.argv[3]
pat=re.compile(r'Executor\.exec\((-?\d+)L\)')
miss=set(); files=0; hits=0
for root,_,fs in os.walk(src):
    for f in fs:
        p=os.path.join(root,f); t=open(p,encoding='utf-8',errors='replace').read()
        if 'Executor.exec(' not in t: continue
        def rep(m):
            global hits
            k=m.group(1)
            if k in strings: hits+=1; return json.dumps(strings[k],ensure_ascii=False)+'/*exec%s*/'%k
            miss.add(k); return m.group(0)
        t2=pat.sub(rep,t); o=os.path.join(dst,os.path.relpath(p,src)); os.makedirs(os.path.dirname(o),exist_ok=True); open(o,'w').write(t2); files+=1
print('files',files,'replaced',hits,'missing ids',len(miss),sorted(miss)[:10])

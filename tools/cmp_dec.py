#!/usr/bin/env python3
"""compare calls / string refs / syscalls between original and unflattened pseudocode.
usage: cmp_dec.py <orig_dir> <new_dir>"""
import re, sys, os
KW = {'if', 'while', 'for', 'switch', 'return', 'sizeof', 'LOBYTE', 'HIBYTE', 'LODWORD', 'HIDWORD', 'BYTE1', 'BYTE2', 'BYTE3',
      'WORD1', 'SLOBYTE', 'SHIBYTE', 'SLODWORD', 'SHIDWORD', 'LOWORD', 'HIWORD', 'COERCE_FLOAT', 'COERCE_DOUBLE', '__ROR4__', '__ROL4__',
      '__ROR8__', '__ROL8__', 'BYTE4', 'BYTE5', 'BYTE6', 'BYTE7', 'abs', 'do', '__CFADD__', '__CFSUB__', '__OFSUB__', '__OFADD__',
      'JUMPOUT', 'v'}
def feats(path):
    t = open(path).read()
    body = t.split('{', 1)[1] if '{' in t else t
    calls = {}
    for m in re.finditer(r'\b([A-Za-z_][\w:.]*)\s*\(', body):
        n = m.group(1)
        if n in KW or n in ('int','char','unsigned','__int64','_BYTE','_DWORD','_QWORD','_WORD','bool','void') or re.match(r'^(v|a)\d+$', n): continue
        calls[n] = calls.get(n, 0) + 1
    strs = set(re.findall(r'\bstr_\w+', body)) | set(re.findall(r'"(?:[^"\\]|\\.)*"', body))
    sysc = set(re.findall(r'linux_eabi_syscall\(\s*(\w+)', body)) | set(re.findall(r'__NR_\w+', body))
    globs = set(re.findall(r'\b(?:qword|dword|byte|off|unk|word|stru|xmmword|str_\w*?)_([0-9A-F]{5,})\b', body))
    return calls, strs, sysc, globs, t.count('\n')
def main():
    a, b = sys.argv[1], sys.argv[2]
    ok_all = True
    for f in sorted(os.listdir(a)):
        if not f.endswith('.c') or not os.path.exists(os.path.join(b, f)): continue
        ca, sa, ya, ga, la = feats(os.path.join(a, f))
        cb, sb, yb, gb, lb = feats(os.path.join(b, f))
        mc = set(ca) - set(cb); xc = set(cb) - set(ca)
        ms = sa - sb; my = ya - yb; mg = ga - gb
        ok = not (mc or ms or my or mg)
        ok_all &= ok
        print('%-16s %s lines %5d -> %5d calls %3d/%3d strs %3d/%3d sys %2d/%2d globs %3d/%3d' % (f, 'OK  ' if ok else 'DIFF', la, lb, len(set(cb) & set(ca)), len(ca), len(sb & sa), len(sa), len(yb & ya), len(ya), len(gb & ga), len(ga)))
        for nm, s in (('missing calls', mc), ('extra calls', xc), ('missing strs', ms), ('missing syscalls', my), ('missing globals', mg)):
            if s: print('    %s: %s' % (nm, ' '.join(sorted(s))[:600]))
    sys.exit(0 if ok_all else 1)
main()

"""Headless IDA: BCF cleanup + decompile a list of functions.
usage: [CAVES=n] DEC_OUT=dir DEC_LIST=ea,ea,... idat -A -S tools/ida/ida_batch_dec.py lib.so
CAVES = number of 16-byte trampoline caves used by ollvm_unflatten.py (`<out>.caves`).
"""
import ida_auto, ida_hexrays, ida_pro, idc, os, ida_funcs
ida_auto.auto_wait()
_here = os.path.dirname(os.path.abspath(globals().get("__file__") or os.path.join(os.environ.get("MIAF_IDA_DIR", "."), "_")))
exec(open(os.path.join(_here, "ida_miaf_deobf.py")).read())
miaf_deobf()
import ida_segment, ida_bytes, ida_ua, idautils
eh = ida_segment.get_segm_by_name(".eh_frame")
if eh and os.environ.get("CAVES"):
    n = int(os.environ["CAVES"])
    lo = eh.end_ea - 16*n - 16
    ida_bytes.del_items(lo, ida_bytes.DELIT_SIMPLE, eh.end_ea - lo)
    eh.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC
    ida_segment.set_segm_class(eh, "CODE"); eh.update()
    for a in range(lo, eh.end_ea, 4): ida_ua.create_insn(a)
    ida_auto.auto_wait()
    for f in idautils.Functions():
        ida_funcs.reanalyze_function(ida_funcs.get_func(f))
    ida_auto.auto_wait()
out=os.environ.get("DEC_OUT"); os.makedirs(out,exist_ok=True)
for a in os.environ.get("DEC_LIST").split(","):
    ea=int(a,16)
    if not ida_funcs.get_func(ea): ida_funcs.add_func(ea)
    fn=ida_funcs.get_func(ea)
    if eh and fn:
        for _ in range(8):
            added=False
            for h in list(idautils.FuncItems(fn.start_ea)):
                for t in idautils.CodeRefsFrom(h,0):
                    if eh.start_ea<=t<eh.end_ea and not ida_funcs.get_func(t):
                        # extend the tail over the whole cave code (clones are longer than 12 bytes)
                        e=t; tg=set()
                        while e<eh.end_ea:
                            ins=ida_ua.insn_t(); n=ida_ua.decode_insn(ins,e)
                            if n<=0: break
                            m=ins.get_canon_mnem()
                            for r in idautils.CodeRefsFrom(e,0):
                                if t<=r<eh.end_ea: tg.add(r)
                            e+=n
                            mn=idc.print_insn_mnem(e-n).upper()
                            if mn in ('B','RET','BR') and e not in tg: break
                        ida_funcs.append_func_tail(fn,t,e); added=True
            if not added: break
    try: s=str(ida_hexrays.decompile(ea))
    except Exception as e: s="ERR %s"%e
    open("%s/sub_%X.c"%(out,ea),"w").write(s)
ida_pro.qexit(0)
